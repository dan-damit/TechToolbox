#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestPlatform.ObjectModel;
using Microsoft.VisualStudio.TestPlatform.ObjectModel.Client;
using Microsoft.VisualStudio.TestPlatform.ObjectModel.Logging;
using Microsoft.TestPlatform.VsTestConsole.TranslationLayer;
using Microsoft.TestPlatform.VsTestConsole.TranslationLayer.Interfaces;

internal static class ExplicitCaseDriver
{
    private const string TestClass = "TechToolbox.Agent.Tests.D05NativeFirstPreparationTests";
    private const string Theory = "Synthetic_W07_capture_refuses_missing_stale_or_uncorrelated_inputs";
    private const string Executor = "executor://xunit/VsTestRunner2/netcoreapp";
    private const string CandidateDomain = "IA-0002-D05-PREP-CANDIDATE-ID-V1\n";
    private const string InputHeader = "IA-0002-D05-PREP-INPUT-V1";
    private const string RootAuthorizationTaskSha256 = "1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB";
    private const string EvidenceRoot = @"C:\repos\TechToolbox\AI\Artifacts\IA-0002-D05-P2";
    private const string ProposalHash = "CC91C34E8D872B3267EA014B479013A1FF6A8EA84544BE82853FFF263CD1BA95";
    private const int MaxFrameBytes = 512 * 1024;
    private const int MaxManifestBytes = 128 * 1024;
    private const string Settings =
        "<RunSettings><RunConfiguration><DesignMode>true</DesignMode><MaxCpuCount>1</MaxCpuCount>" +
        "</RunConfiguration><xUnit><NoAutoReporters>true</NoAutoReporters>" +
        "<PreEnumerateTheories>true</PreEnumerateTheories><FailSkips>true</FailSkips><MethodDisplay>ClassAndMethod</MethodDisplay>" +
        "<MethodDisplayOptions>None</MethodDisplayOptions></xUnit></RunSettings>\n";

    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly string[] Facts =
    {
        "Synthetic_W07_witness_and_W08_policy_refusal_bind_to_the_exact_modeled_closure",
        "Cross_scope_W08_control_cannot_make_the_consuming_manifest_eligible",
        "Completed_synthetic_witness_with_replaced_leaf_is_quarantined_against_the_bound_identity",
        "Unavailable_synthetic_W08_control_and_late_backfill_cannot_turn_refusal_into_acceptance",
        "Unavailable_synthetic_custody_leaves_frozen_evidence_in_unresolved_closure"
    };
    private static readonly (string Defect, string Refusal)[] Rows =
    {
        ("absent", "IncompleteObservation"),
        ("incomplete", "IncompleteObservation"),
        ("stale", "IncompleteObservation"),
        ("foreign channel", "IncompleteObservation"),
        ("wrong scope", "InvalidScope"),
        ("substituted seal bytes", "WrongSeal")
    };

    private static int Main(string[] args)
    {
        string? candidateId = null;
        bool dispatchStarted = false;
        bool dispatchReconciled = false;
        try
        {
            Inputs inputs = ReadInputs(args, out FileIdentity ownerDecision);
            using var stdin = new BufferedStream(Console.OpenStandardInput());
            Checkpoint pre = ReadPreDiscovery(stdin, inputs, ownerDecision);
            var options = new TestPlatformOptions { SkipDefaultAdapters = true, CollectMetrics = false };
            IVsTestConsoleWrapper runner = new VsTestConsoleWrapper(inputs.Console.Path);
            try
            {
                runner.StartSession();
                runner.InitializeExtensions(new[] { inputs.Adapter.Path });
                var discovery = new Discovery();
                runner.DiscoverTests(new[] { inputs.Assembly.File.Path }, Settings, options, discovery);
                TestCase[] retained = discovery.Freeze(inputs.Assembly.File.Path);
                CaseRecord[] inventory = Inventory(retained, inputs.Assembly.File.Path);
                byte[] evidence = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    pre.Attempt, pre.Session, pre.BindingSha256, inputs, settings = Settings, settingsSha256 = SettingsHash,
                    callbacks = discovery.Callbacks, inventory
                });
                string evidenceHash = Hash(evidence);
                Emit("review-required", new { sha256 = evidenceHash, bytes = Convert.ToBase64String(evidence) });

                byte[] inventoryBytes = JsonSerializer.SerializeToUtf8Bytes(inventory);
                string inventoryHash = Hash(inventoryBytes);
                InventoryReview review = ReadInventoryReview(stdin, pre, evidenceHash, inventoryHash);
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                digest.AppendData(Utf8.GetBytes(CandidateDomain));
                digest.AppendData(review.Manifest);
                candidateId = Convert.ToHexStringLower(digest.GetHashAndReset());
                string manifestHash = Hash(review.Manifest);
                Emit("evidence-binding", new
                {
                    candidateId, manifestSha256 = manifestHash, pre.Attempt, pre.BindingSha256,
                    pre.Activation, pre.Disposition, inventoryDisposition = review.Disposition,
                    closureSha256 = pre.ClosureSha256, inventorySha256 = inventoryHash, discoverySha256 = evidenceHash
                });

                DateTimeOffset finalExpiry = ReadDispatchCheck(stdin, pre, review, candidateId, manifestHash);
                Require(inputs == ReadInputs(args, out FileIdentity currentDecision) && currentDecision == ownerDecision,
                    "Approved assembly, console, adapter or owner decision changed.");
                VerifyFiles(pre.Artifacts.Concat(pre.Closure).Append(pre.Disposition.Record).Append(review.Disposition.Record));
                VerifyManifestFiles(inputs.Root, pre.Preliminary);
                Require(JsonSerializer.SerializeToUtf8Bytes(Inventory(retained, inputs.Assembly.File.Path))
                    .AsSpan().SequenceEqual(inventoryBytes), "Retained cases changed after review.");

                var run = new Run(candidateId, inventory);
                Require(DateTimeOffset.UtcNow < finalExpiry, "The final continuation expired before dispatch.");
                dispatchStarted = true;
                runner.RunTests(retained, Settings, options, run);
                run.Verify();
                dispatchReconciled = true;
            }
            finally
            {
                runner.EndSession();
            }
            Emit("execution-reconciled", new { candidateId, pre.Attempt, count = 11 });
            return 0;
        }
        catch (Exception error)
        {
            // Report the stopped attempt, never continue or retry after an error.
            Console.Error.WriteLine(JsonSerializer.Serialize(new
            {
                kind = dispatchStarted ? "terminal-after-dispatch" : "stopped-before-dispatch",
                candidateId, dispatchReconciled, error = error.ToString()
            }));
            return 1;
        }
    }

    private static string SettingsHash => Hash(Utf8.GetBytes(Settings));

    // These records correlate externally governed decisions. They prove neither authorship
    // nor that a workspace-controlled copy reflects current external status.
    private static Checkpoint ReadPreDiscovery(Stream stdin, Inputs inputs, FileIdentity ownerDecision)
    {
        string challenge = Request("pre-discovery", new { inputs, ownerDecision, settingsSha256 = SettingsHash });
        var frame = ReadFrame(stdin, "pre-discovery", challenge, DateTimeOffset.UtcNow.AddMinutes(30),
            "attempt", "activation", "disposition", "preliminary", "closure", "artifacts");
        string attempt = Text(frame, "attempt");
        Require(Guid.TryParseExact(attempt, "D", out Guid attemptId) && attemptId != Guid.Empty
            && attempt == attemptId.ToString("D"), "Expected the activation's canonical attempt ID.");
        var owner = Fields(frame["activation"], "id", "owner", "status", "proposalSha256", "attempt", "root",
            "notBeforeUtc", "expiresUtc", "bindingSha256", "record");
        FileIdentity ownerRecord = EvidenceFile(owner["record"]);
        var activation = new LocalDecision(Text(owner, "id"), Utc(owner, "notBeforeUtc"), Utc(owner, "expiresUtc"), ownerRecord);
        Require(Text(owner, "owner") == "Dan" && Text(owner, "status") == "ACTIVE"
            && ownerRecord == ownerDecision && Text(owner, "proposalSha256") == ProposalHash
            && Text(owner, "attempt") == attempt && Text(owner, "root") == inputs.Root
            && activation.Expires - activation.Issued == TimeSpan.FromHours(24),
            "Owner activation does not match the proposal, attempt, candidate, or 24-hour window.");
        CheckWindow(activation);

        FileIdentity[] closure = Files(frame["closure"], ReadIdentity);
        RequireClosure(closure, inputs);
        var artifactFields = Fields(frame["artifacts"], "evaluatedCompile", "actualCompile", "binaryLog",
            "reachability", "isolation", "buildPlan", "effectiveConfiguration", "packageClosure");
        var artifacts = artifactFields.OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .ToDictionary(pair => pair.Key, pair => EvidenceFile(pair.Value), StringComparer.Ordinal);
        FileIdentity[] evidenceFiles = artifacts.Values.ToArray();
        Require(evidenceFiles.Select(f => f.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() == evidenceFiles.Length
            && !evidenceFiles.Any(f => f.Path.Equals(ownerRecord.Path, StringComparison.OrdinalIgnoreCase)),
            "Preflight artifacts must be distinct from one another and the owner decision.");
        byte[] preliminary = Binary(frame, "preliminary");
        Manifest baseline = ParseManifest(preliminary);
        RequirePreliminary(baseline, inputs, attempt, closure, artifacts);
        string closureHash = Hash(JsonSerializer.SerializeToUtf8Bytes(closure));
        string planHash = Hash(JsonSerializer.SerializeToUtf8Bytes(new
        {
            attempt, inputs, ownerDecisionId = activation.Id,
            proposalSha256 = ProposalHash, preliminarySha256 = Hash(preliminary), closureSha256 = closureHash,
            artifacts, settingsSha256 = SettingsHash
        }));
        Require(Text(owner, "bindingSha256") == planHash, "Owner activation projection does not bind the measured inputs.");
        string bindingHash = Hash(JsonSerializer.SerializeToUtf8Bytes(new { planSha256 = planHash, ownerDecision.Sha256 }));
        LocalDecision disposition = ReadDisposition(frame["disposition"], "pre-discovery", attempt,
            activation, bindingHash, activation.Issued);
        VerifyFiles(closure.Concat(evidenceFiles));
        VerifyManifestFiles(inputs.Root, baseline);
        CheckWindow(activation);
        CheckWindow(disposition);
        Emit("pre-discovery-correlated", new { attempt, session = challenge, activation, disposition, bindingSha256 = bindingHash,
            closureSha256 = closureHash, preliminarySha256 = Hash(preliminary), artifacts });
        return new Checkpoint(attempt, challenge, activation, disposition, bindingHash, closureHash, closure, evidenceFiles, baseline);
    }

    private static InventoryReview ReadInventoryReview(Stream stdin, Checkpoint pre, string evidenceHash, string inventoryHash)
    {
        DateTimeOffset ready = DateTimeOffset.UtcNow;
        var binding = new
        {
            pre.Attempt, pre.Session, pre.BindingSha256, pre.ClosureSha256, preDiscoverySha256 = pre.Disposition.Record.Sha256,
            discoverySha256 = evidenceHash, inventorySha256 = inventoryHash
        };
        string bindingHash = Hash(JsonSerializer.SerializeToUtf8Bytes(binding));
        string challenge = Request("pre-execution", new { binding, bindingSha256 = bindingHash });
        var frame = ReadFrame(stdin, "pre-execution", challenge, Deadline(pre, ready.AddMinutes(30)),
            "disposition", "manifest");
        LocalDecision disposition = ReadDisposition(frame["disposition"], "pre-execution", pre.Attempt,
            pre.Activation, bindingHash, Later(ready, pre.Disposition.Issued));
        Require(disposition.Id != pre.Disposition.Id
            && !disposition.Record.Path.Equals(pre.Disposition.Record.Path, StringComparison.OrdinalIgnoreCase)
            && disposition.Record.Sha256 != pre.Disposition.Record.Sha256, "The inventory disposition must be a separate record.");
        byte[] bytes = Binary(frame, "manifest");
        Manifest manifest = ParseManifest(bytes);
        Require(manifest.Files.SequenceEqual(pre.Preliminary.Files)
            && manifest.Values.Count == pre.Preliminary.Values.Count + 2
            && pre.Preliminary.Values.All(pair => manifest.Values.TryGetValue(pair.Key, out string? value) && value == pair.Value)
            && manifest.Values.TryGetValue("discovery-evidence-sha256", out string? discovery) && discovery == evidenceHash
            && manifest.Values.TryGetValue("discovery-inventory-sha256", out string? inventory) && inventory == inventoryHash,
            "Final manifest must preserve the reviewed preliminary inputs and add only the reviewed discovery bindings.");
        CheckWindow(pre.Activation);
        CheckWindow(pre.Disposition);
        CheckWindow(disposition);
        return new InventoryReview(disposition, bytes);
    }

    private static DateTimeOffset ReadDispatchCheck(Stream stdin, Checkpoint pre, InventoryReview review,
        string candidateId, string manifestHash)
    {
        DateTimeOffset ready = DateTimeOffset.UtcNow;
        string challenge = Request("dispatch", new
        {
            pre.Attempt, pre.BindingSha256, pre.Activation, pre.Disposition, inventoryDisposition = review.Disposition,
            candidateId, manifestSha256 = manifestHash
        });
        DateTimeOffset limit = Earliest(Deadline(pre, ready.AddMinutes(2)), review.Disposition.Expires);
        var frame = ReadFrame(stdin, "dispatch", challenge, limit, "attempt", "bindingSha256", "ownerDecisionId",
            "ownerDecisionSha256", "preDiscoverySha256", "preExecutionSha256", "candidateId", "manifestSha256",
            "activationStatus", "preDiscoveryStatus", "preExecutionStatus", "checkedUtc");
        DateTimeOffset checkedAt = Utc(frame, "checkedUtc");
        Require(Text(frame, "attempt") == pre.Attempt && Text(frame, "bindingSha256") == pre.BindingSha256
            && Text(frame, "ownerDecisionId") == pre.Activation.Id && Text(frame, "ownerDecisionSha256") == pre.Activation.Record.Sha256
            && Text(frame, "preDiscoverySha256") == pre.Disposition.Record.Sha256
            && Text(frame, "preExecutionSha256") == review.Disposition.Record.Sha256
            && Text(frame, "candidateId") == candidateId && Text(frame, "manifestSha256") == manifestHash
            && Text(frame, "activationStatus") == "ACTIVE" && Text(frame, "preDiscoveryStatus") == "PASS"
            && Text(frame, "preExecutionStatus") == "PASS" && checkedAt >= ready
            && checkedAt <= DateTimeOffset.UtcNow && DateTimeOffset.UtcNow < limit,
            "Final continuation is stale, non-current, or bound to other evidence.");
        Emit("dispatch-correlated", new { candidateId, pre.Attempt, manifestSha256 = manifestHash, checkedUtc = checkedAt });
        return limit;
    }

    private static LocalDecision ReadDisposition(JsonElement json, string phase, string attempt,
        LocalDecision activation, string bindingHash, DateTimeOffset earliest)
    {
        var fields = Fields(json, "id", "phase", "attempt", "ownerDecisionId", "ownerDecisionSha256", "reviewer", "role",
            "bindingSha256", "status", "rationale", "decidedUtc", "expiresUtc", "record");
        FileIdentity record = EvidenceFile(fields["record"]);
        var decision = new LocalDecision(Text(fields, "id"), Utc(fields, "decidedUtc"), Utc(fields, "expiresUtc"), record);
        Require(Text(fields, "phase") == phase && Text(fields, "attempt") == attempt
            && Text(fields, "ownerDecisionId") == activation.Id && Text(fields, "ownerDecisionSha256") == activation.Record.Sha256
            && Text(fields, "reviewer") == "Luna High" && Text(fields, "role") == "independent-reviewer"
            && Text(fields, "bindingSha256") == bindingHash && Text(fields, "status") == "PASS"
            && decision.Issued >= earliest && decision.Expires <= activation.Expires
            && !record.Path.Equals(activation.Record.Path, StringComparison.OrdinalIgnoreCase)
            && record.Sha256 != activation.Record.Sha256, "Independent disposition is invalid, non-current, or bound to other evidence.");
        _ = Text(fields, "rationale");
        VerifyFiles(new[] { record });
        CheckWindow(decision);
        return decision;
    }

    private static DateTimeOffset Earliest(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
    private static DateTimeOffset Later(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;
    private static DateTimeOffset Deadline(Checkpoint pre, DateTimeOffset limit) =>
        Earliest(limit, Earliest(pre.Activation.Expires, pre.Disposition.Expires));

    private static void CheckWindow(LocalDecision decision)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Require(decision.Issued <= now && now < decision.Expires, $"Decision outside its UTC window: {decision.Id}");
    }

    private static string Request(string phase, object binding)
    {
        string challenge = Guid.NewGuid().ToString("D");
        Emit("continuation-required", new { phase, challenge, binding });
        return challenge;
    }

    // One LF-terminated UTF-8 JSON object per request; the challenge only correlates this live exchange.
    private static Dictionary<string, JsonElement> ReadFrame(Stream stdin, string phase, string challenge,
        DateTimeOffset until, params string[] keys)
    {
        TimeSpan remaining = until - DateTimeOffset.UtcNow;
        Require(remaining > TimeSpan.Zero, $"Checkpoint expired: {phase}");
        byte[] bytes = Task.Run(() =>
        {
            using var frame = new MemoryStream();
            for (int i = 0; i <= MaxFrameBytes; i++)
            {
                int next = stdin.ReadByte();
                if (next == '\n')
                    return frame.ToArray();
                Require(next >= 0, $"EOF before the {phase} continuation was complete.");
                if (i < MaxFrameBytes)
                    frame.WriteByte((byte)next);
            }
            throw new InvalidDataException($"Continuation exceeds the byte limit: {phase}");
        }).WaitAsync(remaining).GetAwaiter().GetResult();
        Require(DateTimeOffset.UtcNow < until, $"Continuation timed out: {phase}");
        using JsonDocument document = JsonDocument.Parse(Utf8.GetString(bytes), new JsonDocumentOptions { MaxDepth = 8 });
        var fields = Fields(document.RootElement, keys.Concat(new[] { "phase", "challenge" }).ToArray());
        Require(Text(fields, "phase") == phase && Text(fields, "challenge") == challenge,
            "Continuation phase or live request does not match.");
        return fields;
    }

    private static Dictionary<string, JsonElement> Fields(JsonElement json, params string[] names)
    {
        Require(json.ValueKind == JsonValueKind.Object, "Expected a JSON record.");
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in json.EnumerateObject())
            Require(names.Contains(property.Name, StringComparer.Ordinal) && fields.TryAdd(property.Name, property.Value.Clone()),
                $"Unexpected or duplicate field: {property.Name}");
        Require(fields.Count == names.Length, "Required JSON fields are missing.");
        return fields;
    }

    private static string Text(Dictionary<string, JsonElement> fields, string name, int maxLength = 4096)
    {
        JsonElement element = fields[name];
        string? value = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength || value.Trim() != value || value.Any(char.IsControl))
            throw new InvalidDataException($"Invalid text field: {name}");
        return value;
    }

    private static DateTimeOffset Utc(Dictionary<string, JsonElement> fields, string name)
    {
        Require(DateTimeOffset.TryParseExact(Text(fields, name), "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time), $"Invalid UTC field: {name}");
        return time;
    }

    private static byte[] Binary(Dictionary<string, JsonElement> fields, string name)
    {
        string encoded = Text(fields, name, ((MaxManifestBytes + 2) / 3) * 4);
        byte[] bytes = Convert.FromBase64String(encoded);
        Require(bytes.Length <= MaxManifestBytes && Convert.ToBase64String(bytes) == encoded, $"Noncanonical or oversized {name}.");
        return bytes;
    }

    private static bool IsHash(string value) =>
        value.Length == 64 && value.All(c => char.IsAsciiDigit(c) || c is >= 'A' and <= 'F');

    private static FileIdentity ReadIdentity(JsonElement json)
    {
        var fields = Fields(json, "path", "length", "sha256");
        string path = CanonicalPath(Text(fields, "path"));
        string hash = Text(fields, "sha256");
        if (fields["length"].ValueKind != JsonValueKind.Number || !fields["length"].TryGetInt64(out long length)
            || length < 0 || !IsHash(hash))
            throw new InvalidDataException($"Invalid file identity: {path}");
        return new FileIdentity(path, length, hash);
    }

    private static FileIdentity EvidenceFile(JsonElement json)
    {
        FileIdentity file = ReadIdentity(json);
        Require(file.Path != EvidenceRoot && Under(file.Path, EvidenceRoot) && file.Length > 0,
            "Expected a nonempty file under the bound evidence root.");
        return file;
    }

    private static FileIdentity[] Files(JsonElement json, Func<JsonElement, FileIdentity> read)
    {
        Require(json.ValueKind == JsonValueKind.Array && json.GetArrayLength() is > 0 and <= 256, "Invalid file inventory size.");
        FileIdentity[] files = json.EnumerateArray().Select(read).OrderBy(f => f.Path, StringComparer.Ordinal).ToArray();
        Require(files.Select(f => f.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() == files.Length,
            "Duplicate paths in file inventory.");
        return files;
    }

    private static void RequireClosure(FileIdentity[] closure, Inputs inputs)
    {
        Require(closure.Contains(inputs.Assembly.File) && closure.Contains(inputs.Console) && closure.Contains(inputs.Adapter),
            "Measured assembly, console or adapter is absent from the reviewed binary closure.");
        foreach (Assembly assembly in new[] { typeof(ExplicitCaseDriver).Assembly, typeof(TestCase).Assembly,
            typeof(VsTestConsoleWrapper).Assembly, typeof(object).Assembly })
            Require(closure.Any(f => f.Path == CanonicalPath(assembly.Location)), "A loaded runtime input is absent from the closure.");
        string assemblyDirectory = Path.GetDirectoryName(inputs.Assembly.File.Path)!;
        Require(closure.Any(f => f.Path == Path.Combine(assemblyDirectory, "testhost.dll")),
            "Candidate test host is absent from the reviewed closure.");
    }

    private static void VerifyFiles(IEnumerable<FileIdentity> files)
    {
        foreach (FileIdentity file in files)
            Require(file == ReadFile(file.Path, file.Sha256), $"Bound file identity changed: {file.Path}");
    }

    private static Manifest ParseManifest(byte[] bytes)
    {
        string[] lines = Utf8.GetString(bytes).Split('\n');
        Require(lines.Length >= 4 && lines[0] == InputHeader && lines[^1] == "",
            "Expected R-005 V1 header, records and final LF.");
        var files = new List<ManifestFile>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        string previous = "";
        foreach (string line in lines.Skip(1).SkipLast(1))
        {
            string[] fields = line.Split('\t');
            Require(fields.Length >= 3 && fields[0] is "F" or "V", "Invalid R-005 record type or shape.");
            string key = fields[0] + "\t" + fields[1];
            Require(string.CompareOrdinal(previous, key) < 0, "R-005 records are duplicated or not in encoded ordinal order.");
            previous = key;
            string identifier = DecodeUrl(fields[1]);
            if (fields[0] == "F")
            {
                if (fields.Length != 4 || !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out long length)
                    || length < 0 || length.ToString(CultureInfo.InvariantCulture) != fields[2] || !IsHash(fields[3]))
                    throw new InvalidDataException("Invalid R-005 file length or SHA-256.");
                Require(SafeRelativePath(identifier) && paths.Add(identifier), $"Unsafe or duplicate R-005 path: {identifier}");
                files.Add(new ManifestFile(identifier, length, fields[3]));
            }
            else
            {
                Require(fields.Length == 3 && !string.IsNullOrWhiteSpace(identifier)
                    && identifier.Trim() == identifier && !identifier.Any(char.IsControl)
                    && values.TryAdd(identifier, DecodeUrl(fields[2])), "Invalid or duplicate R-005 scalar.");
            }
        }
        Require(files.Count != 0 && values.Count != 0, "R-005 is missing its input files or scalar bindings.");
        return new Manifest(files.ToArray(), values);
    }

    private static string DecodeUrl(string encoded)
    {
        Require(encoded.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') && encoded.Length % 4 != 1,
            "R-005 requires unpadded base64url.");
        byte[] bytes = Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/') + new string('=', (4 - encoded.Length % 4) % 4));
        Require(Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') == encoded,
            "Noncanonical R-005 base64url.");
        return Utf8.GetString(bytes);
    }

    private static bool SafeRelativePath(string path)
    {
        const string invalid = "\\:*?\"<>|";
        return path.Split('/').All(part => part.Length != 0 && part is not "." and not ".."
            && !part.EndsWith('.') && !part.EndsWith(' ')
            && !part.Any(c => char.IsControl(c) || invalid.Contains(c))
            && !IsDeviceName(part.Split('.')[0].TrimEnd(' ').ToUpperInvariant()));
    }

    private static bool IsDeviceName(string name) =>
        name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
        || (name.Length == 4 && (name.StartsWith("COM", StringComparison.Ordinal) || name.StartsWith("LPT", StringComparison.Ordinal))
            && "123456789\u00b9\u00b2\u00b3".Contains(name[3]));

    private static void RequirePreliminary(Manifest manifest, Inputs inputs, string attempt, FileIdentity[] closure,
        Dictionary<string, FileIdentity> artifacts)
    {
        var expected = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["parent-head"] = "7e5d974ab918a0973779e08277ca6dcebe863bc1",
            ["agent-head"] = "b2630a09d56cd38c932ddd7c927c127a330c0280",
            ["agent-gitlink"] = "b2630a09d56cd38c932ddd7c927c127a330c0280",
            ["p2-proposal-sha256"] = ProposalHash,
            ["candidate-root"] = inputs.Root,
            ["attempt"] = attempt,
            ["test-class"] = TestClass,
            ["run-settings-sha256"] = SettingsHash
        };
        foreach (var artifact in artifacts)
            expected.Add($"preflight-{artifact.Key}-sha256", artifact.Value.Sha256);
        foreach (var pair in expected)
            Require(manifest.Values.TryGetValue(pair.Key, out string? value) && value == pair.Value,
                $"Missing or mismatched preliminary binding: {pair.Key}");
        // Other operational detail is bound through the named preflight artifacts, not arbitrary scalars.
        Require(manifest.Values.Count == expected.Count, "Preliminary inventory contains unapproved scalar fields.");

        const string tests = "src/TechToolbox.Agent/Tests/";
        string[] requiredSources =
        {
            "D05NativeFirstPreparationTests", "D05RepairBDArtifactContracts", "D05RepairBDCustodyContracts",
            "D05RepairBDDecisionLifecycle", "D05RepairBDDecisionManifest", "D05RepairBDEvidenceBinding",
            "D05RepairBDTestScenario", "D05RepairBFixtureContracts", "D05RepairBObservationEnvelope",
            "D05RepairBObserverChannelContracts", "D05RepairBObserverChannelModel"
        };
        var byPath = manifest.Files.ToDictionary(f => f.Path, StringComparer.Ordinal);
        foreach (string source in requiredSources)
            Require(byPath.ContainsKey(tests + source + ".cs"), $"Missing authored input: {source}");
        RequireInputHash(byPath, tests + "D05NativeFirstPreparationTests.cs", "5709972DA3510784D6CBA3C3504CDBE46DB1DD11BE6A3DC9A8FE9BFBADF337E3");
        RequireInputHash(byPath, "Preparation/D05P2/CandidateProfile.targets", "2132CAC075CC059D95E402EC9E8F1C9BB51A07F630657EFBB01FDDBFEF768694");
        RequireInputHash(byPath, "Preparation/D05P2/D05P2RestoreProfile.targets", "F7AE3F2D2FEB1F2030C9D1909251022BBACA0F32E960237194F0AD53F8020C16");
        RequireInputHash(byPath, "Preparation/D05P2/D05P2RootBinding.targets", "8C503ADC864942B4E698C0020D34C2950BA8D25CA1851D733E47DDD9C2FA8070");
        RequireInputHash(byPath, "Preparation/D05P2/D05P2RootAuthorization.props", "2310C673766F64C35A1ABA83B6949F3E4547E7B36B1CFCEC02C33889A7E92D68");
        RequireInputHash(byPath, "Preparation/D05P2/Microsoft.NET.Test.Sdk.Program.cs", "D66F12F9433816A8C7DC1B2ACB9E1010F5418F5EEB51E80F1DF57AA1DCAB8D8A");
        string rootAuthorizationPath = Path.Combine(inputs.Root, "Preparation", "D05P2", "D05P2RootAuthorization.props");
        ReadFile(rootAuthorizationPath, byPath["Preparation/D05P2/D05P2RootAuthorization.props"].Sha256);
        XDocument rootAuthorization = XDocument.Load(rootAuthorizationPath, LoadOptions.None);
        XElement[] authorizedRoots = rootAuthorization.Root?.Elements("ItemGroup")
            .SelectMany(group => group.Elements("D05P2AuthorizedRoot")).ToArray() ?? Array.Empty<XElement>();
        Require(authorizedRoots.Length == 1, "Root authorization must contain exactly one candidate root.");
        string? authorizedRootValue = (string?)authorizedRoots[0].Attribute("Include");
        string? authorizedTaskSha256 = (string?)authorizedRoots[0].Attribute("TaskSha256");
        Require(authorizedRootValue is not null && authorizedTaskSha256 == RootAuthorizationTaskSha256,
            "Root authorization is missing its bound root or task identity.");
        string authorizedRoot = Path.TrimEndingDirectorySeparator(CanonicalPath(authorizedRootValue!));
        Require(string.Equals(authorizedRoot, inputs.Root, StringComparison.OrdinalIgnoreCase),
            "Candidate root differs from the hash-bound authorization.");
        Require(byPath.ContainsKey("global.json") && byPath.ContainsKey(tests + "TechToolbox.Agent.Tests.csproj")
            && byPath.ContainsKey("src/TechToolbox.Agent/Directory.Build.props"), "Pinned project or SDK inputs are missing.");
        var binaryPaths = closure.Select(f => f.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Require(!manifest.Files.Any(f => binaryPaths.Contains(Path.Combine(inputs.Root, f.Path.Replace('/', '\\')))),
            "Runtime binary identities belong in evidence, not R-005 input file records.");
    }

    private static void RequireInputHash(Dictionary<string, ManifestFile> files, string path, string sha256) =>
        Require(files.TryGetValue(path, out ManifestFile? file) && file.Sha256 == sha256, $"Missing or mismatched pinned input: {path}");

    private static void VerifyManifestFiles(string root, Manifest manifest)
    {
        foreach (ManifestFile file in manifest.Files)
        {
            string path = Path.Combine(root, file.Path.Replace('/', '\\'));
            Require(Under(path, root) && ReadFile(path, file.Sha256).Length == file.Length,
                $"R-005 input identity changed: {file.Path}");
        }
    }

    private static Inputs ReadInputs(string[] args, out FileIdentity ownerDecision)
    {
        Require(args.Length == 8,
            "Expected candidate root, test assembly and SHA-256, console and SHA-256, adapter and SHA-256, and owner decision path.");
        string ownerPath = CanonicalPath(args[7]);
        Require(ownerPath != EvidenceRoot && Under(ownerPath, EvidenceRoot), "Owner decision must be under the bound evidence root.");
        ownerDecision = MeasureFile(ownerPath);
        Require(ownerDecision.Length > 0, "Owner decision is empty.");
        string root = Path.TrimEndingDirectorySeparator(CanonicalPath(args[0]));
        Require(!string.Equals(root, Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase)
            && !Under(root, @"C:\repos\TechToolbox") && !Under(@"C:\repos\TechToolbox", root)
            && !File.Exists(Path.Combine(root, ".git")) && !Directory.Exists(Path.Combine(root, ".git")),
            "The candidate must be isolated from the original repositories.");
        string assemblyPath = CanonicalPath(args[1]);
        string adapterPath = CanonicalPath(args[5]);
        Require(Under(assemblyPath, Path.Combine(root, @"src\TechToolbox.Agent\Tests"))
            && Path.GetFileName(assemblyPath) == "TechToolbox.Agent.Tests.dll"
            && Path.GetDirectoryName(assemblyPath) == Path.GetDirectoryName(adapterPath)
            && Path.GetFileName(adapterPath) == "xunit.runner.visualstudio.testadapter.dll",
            "Unexpected assembly or adapter path.");
        FileIdentity assembly = ReadFile(assemblyPath, args[2]);
        FileIdentity console = ReadFile(args[3], args[4]);
        Require(Path.GetFileName(console.Path) == "vstest.console.dll", "Expected the pinned SDK VSTest console DLL.");
        FileIdentity adapter = ReadFile(adapterPath, args[6]);
        using var stream = File.OpenRead(assembly.Path);
        using var pe = new PEReader(stream);
        Require(pe.HasMetadata, "Candidate assembly has no managed metadata.");
        MetadataReader metadata = pe.GetMetadataReader();
        Guid mvid = metadata.GetGuid(metadata.GetModuleDefinition().Mvid);
        string? fullName = AssemblyName.GetAssemblyName(assembly.Path).FullName;
        Require(metadata.IsAssembly && mvid != Guid.Empty && fullName is not null, "Candidate assembly identity is incomplete.");
        return new Inputs(root, new AssemblyIdentity(assembly, fullName!, mvid), console, adapter);
    }

    private static bool Under(string path, string root) =>
        path.Equals(root, StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static string CanonicalPath(string path)
    {
        Require(OperatingSystem.IsWindows() && Path.IsPathFullyQualified(path)
            && path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\'
            && path.IndexOf(':', 2) < 0 && path == Path.GetFullPath(path),
            "Expected an exact canonical local Windows path.");
        for (string? part = Path.TrimEndingDirectorySeparator(path); part is not null; part = Path.GetDirectoryName(part))
            Require((File.GetAttributes(part) & FileAttributes.ReparsePoint) == 0, $"Reparse path rejected: {part}");
        return path;
    }

    private static FileIdentity ReadFile(string path, string expectedHash)
    {
        FileIdentity file = MeasureFile(path);
        Require(expectedHash == file.Sha256, $"SHA-256 mismatch: {path}");
        return file;
    }

    private static FileIdentity MeasureFile(string path)
    {
        path = CanonicalPath(path);
        using var stream = File.OpenRead(path);
        string sha256 = Convert.ToHexString(SHA256.HashData(stream));
        return new FileIdentity(path, stream.Length, sha256);
    }

    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value));

    private static void Emit(string kind, object value)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(new { kind, value }));
        Console.Out.Flush();
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidDataException(message);
    }

    private sealed record FileIdentity(string Path, long Length, string Sha256);
    private sealed record AssemblyIdentity(FileIdentity File, string FullName, Guid Mvid);
    private sealed record Inputs(string Root, AssemblyIdentity Assembly, FileIdentity Console, FileIdentity Adapter);
    private sealed record LocalDecision(string Id, DateTimeOffset Issued, DateTimeOffset Expires, FileIdentity Record);
    private sealed record ManifestFile(string Path, long Length, string Sha256);
    private sealed record Manifest(ManifestFile[] Files, Dictionary<string, string> Values);
    private sealed record Checkpoint(string Attempt, string Session, LocalDecision Activation, LocalDecision Disposition,
        string BindingSha256, string ClosureSha256, FileIdentity[] Closure, FileIdentity[] Artifacts, Manifest Preliminary);
    private sealed record InventoryReview(LocalDecision Disposition, byte[] Manifest);
    private sealed record CaseRecord(Guid Id, string Source, string ExecutorUri, string Method,
        string DisplayName, string Serialized, string? CodeFile, int Line, string Metadata, string Kind,
        string? Defect, string? Refusal);

    private static CaseRecord Capture(TestCase test, string kind = "", string? defect = null, string? refusal = null)
    {
        var properties = test.Properties.OrderBy(p => p.Id, StringComparer.Ordinal).ToArray();
        var serialized = properties.SingleOrDefault(p => p.Id == "XunitTestCase");
        var metadata = properties.Select(p => new { p.Id, Value = test.GetPropertyValue(p) }).ToArray();
        return new CaseRecord(test.Id, test.Source, test.ExecutorUri.OriginalString, test.FullyQualifiedName,
            test.DisplayName, serialized is null ? "" : test.GetPropertyValue(serialized) as string ?? "",
            test.CodeFilePath, test.LineNumber,
            JsonSerializer.Serialize(new { properties = metadata, traits = test.Traits.Select(t => new { t.Name, t.Value })
                .OrderBy(t => t.Name, StringComparer.Ordinal).ThenBy(t => t.Value, StringComparer.Ordinal).ToArray() }),
            kind, defect, refusal);
    }

    private static CaseRecord[] Inventory(TestCase[] tests, string source)
    {
        var records = new List<CaseRecord>(11);
        var ids = new HashSet<Guid>();
        var identities = new HashSet<string>(StringComparer.Ordinal);
        var payloads = new HashSet<string>(StringComparer.Ordinal);
        Require(tests.Length == 11, "Expected exactly eleven cases.");
        foreach (TestCase test in tests)
        {
            CaseRecord value = Capture(test);
            Require(value.Source == source && value.ExecutorUri == Executor && value.Id != Guid.Empty
                && ids.Add(value.Id) && value.Serialized.Length is > 0 and <= 32768 && payloads.Add(value.Serialized)
                && !test.Properties.Any(p => p.Id.Contains("SkipReason", StringComparison.OrdinalIgnoreCase)
                    && test.GetPropertyValue(p) is not null),
                "Case is outside scope, skipped, malformed, or duplicated.");
            string method = Facts.SingleOrDefault(f => value.Method == $"{TestClass}.{f}") ?? "";
            if (method.Length != 0)
            {
                string[] fields = value.Serialized.Split(':');
                Require(value.DisplayName == value.Method && fields.Length == 7 && fields[0] == "" && fields[1] == "F"
                    && fields[2] == TestClass && fields[3] == method && fields[4] == "1" && fields[5] == "0"
                    && Guid.TryParseExact(fields[6], "N", out Guid collectionId) && collectionId != Guid.Empty
                    && identities.Add(method), "Unexpected serialized fact or duplicate fact.");
                records.Add(value with { Kind = "fact" });
                continue;
            }

            Require(value.Method == $"{TestClass}.{Theory}", "Unexpected test method.");
            var arguments = ReadTheory(value.Serialized);
            Require(Rows.Contains(arguments) && identities.Add(arguments.Defect)
                && value.DisplayName == $"{value.Method}(defect: \"{arguments.Defect}\", refusal: \"{arguments.Refusal}\")",
                "Theory payload and display do not identify a unique authorized literal row.");
            records.Add(value with { Kind = "literal-row", Defect = arguments.Defect, Refusal = arguments.Refusal });
        }
        return records.OrderBy(r => r.Method, StringComparer.Ordinal)
            .ThenBy(r => r.Defect, StringComparer.Ordinal).ToArray();
    }

    // Read the pinned xUnit v2 wire fields as data; never instantiate a serialized test type.
    private static (string Defect, string Refusal) ReadTheory(string payload)
    {
        string[] outer = payload.Split(':', 2);
        Require(outer.Length == 2 && outer[0] == "Xunit.Sdk.XunitTestCase, xunit.execution.{Platform}",
            "Unexpected xUnit serialized case type (a deferred theory is not allowed).");
        var test = Triples(outer[1]);
        Require(test.Count == 5 && ReadString(test, "DefaultMethodDisplay") == "ClassAndMethod"
            && ReadString(test, "DefaultMethodDisplayOptions") == "None"
            && Read(test, "Timeout", "System.Int32") == "0", "Unexpected xUnit case metadata.");
        var method = Triples(Read(test, "TestMethod", "Xunit.Sdk.TestMethod, xunit.execution.{Platform}"));
        var type = Triples(Read(method, "TestClass", "Xunit.Sdk.TestClass, xunit.execution.{Platform}"));
        Require(ReadString(method, "MethodName") == Theory && ReadString(type, "ClassTypeName") == TestClass
            && ReadString(type, "ClassAssemblyName").Split(',')[0] == "TechToolbox.Agent.Tests",
            "Serialized theory method or class differs from the inventory.");
        var args = Triples(Read(test, "TestMethodArguments", "System.Object[]"));
        Require(args.Count == 7 && ReadString(args, "ElementType") == "System.Object"
            && Read(args, "Rank", "System.Int32") == "1"
            && Read(args, "TotalLength", "System.Int32") == "2"
            && Read(args, "Length0", "System.Int32") == "2"
            && Read(args, "LowerBound0", "System.Int32") == "0", "Malformed literal theory arguments.");
        return (ReadString(args, "Item0"), ReadString(args, "Item1"));
    }

    private static Dictionary<string, (string Type, string Value)> Triples(string encoded)
    {
        var fields = new Dictionary<string, (string, string)>(StringComparer.Ordinal);
        foreach (string line in Decode(encoded).Split('\n'))
        {
            string[] parts = line.Split(':', 3);
            Require(parts.Length == 3 && parts.All(p => p.Length != 0)
                && fields.TryAdd(parts[0], (parts[1], parts[2])), "Malformed or duplicate xUnit wire field.");
        }
        return fields;
    }

    private static string Decode(string encoded)
    {
        byte[] bytes = Convert.FromBase64String(encoded);
        Require(Convert.ToBase64String(bytes) == encoded, "Noncanonical xUnit Base64 field.");
        return Utf8.GetString(bytes);
    }

    private static string Read(Dictionary<string, (string Type, string Value)> fields, string key, string type)
    {
        Require(fields.TryGetValue(key, out var value) && value.Type == type, $"Missing or malformed xUnit field: {key}");
        return value.Value;
    }

    private static string ReadString(Dictionary<string, (string Type, string Value)> fields, string key) =>
        Decode(Read(fields, key, "System.String"));

    private sealed class Discovery : ITestDiscoveryEventsHandler2
    {
        private readonly List<TestCase> cases = new();
        private readonly List<DiscoveryCompleteEventArgs> completions = new();
        private readonly List<TestMessageLevel> levels = new();
        public List<JsonElement> Callbacks { get; } = new();

        private void Record(string kind, object? value)
        {
            var entry = JsonSerializer.SerializeToElement(new { kind, value });
            Callbacks.Add(entry);
            Emit("discovery-callback", entry);
        }

        private void Add(string kind, IEnumerable<TestCase>? items)
        {
            TestCase[]? batch = items?.ToArray();
            Record(kind, batch?.Select(t => t is null ? null : Capture(t)).ToArray());
            if (batch is not null)
                cases.AddRange(batch);
        }

        public void HandleDiscoveredTests(IEnumerable<TestCase>? items)
        {
            Require(completions.Count == 0 && items is not null, "Missing or late discovery batch.");
            Add("batch", items);
        }

        public void HandleDiscoveryComplete(DiscoveryCompleteEventArgs args, IEnumerable<TestCase>? lastChunk)
        {
            completions.Add(args);
            Record("completion", args);
            Add("final-chunk", lastChunk);
        }

        public void HandleRawMessage(string rawMessage) => Record("raw", rawMessage);

        public void HandleLogMessage(TestMessageLevel level, string? message)
        {
            levels.Add(level);
            Record("log", new { level, message });
        }

        public TestCase[] Freeze(string source)
        {
            Require(completions.Count == 1, "Missing or duplicate discovery completion.");
            DiscoveryCompleteEventArgs done = completions[0];
            Require(!done.IsAborted && done.TotalCount == 11 && cases.Count == 11 && cases.All(t => t is not null)
                && done.FullyDiscoveredSources is { Count: 1 } && done.FullyDiscoveredSources[0] == source
                && done.PartiallyDiscoveredSources is { Count: 0 } && done.NotDiscoveredSources is { Count: 0 }
                && done.SkippedDiscoveredSources is { Count: 0 }
                && levels.All(l => l == TestMessageLevel.Informational), "Discovery incomplete or reported a warning/error.");
            return cases.ToArray();
        }
    }

    private sealed class Run(string candidateId, CaseRecord[] inventory) : ITestRunEventsHandler
    {
        private readonly Dictionary<Guid, CaseRecord> approved = inventory.ToDictionary(c => c.Id);
        private readonly HashSet<Guid> completed = new();
        private bool done;
        private bool failed;

        public void HandleRawMessage(string rawMessage) => Emit("run-raw", new { candidateId, rawMessage });

        public void HandleLogMessage(TestMessageLevel level, string? message)
        {
            Emit("run-log", new { candidateId, level, message });
            failed |= level != TestMessageLevel.Informational;
        }

        public void HandleTestRunStatsChange(TestRunChangedEventArgs? args)
        {
            Require(!done, "Run results arrived after completion.");
            foreach (TestResult result in args?.NewTestResults ?? Enumerable.Empty<TestResult>())
            {
                CaseRecord actual = Capture(result.TestCase);
                Emit("run-result", new { candidateId, actual, result.Outcome, result.ErrorMessage, result.ErrorStackTrace });
                failed |= !approved.TryGetValue(actual.Id, out CaseRecord? expected)
                    || expected.Source != actual.Source || expected.ExecutorUri != actual.ExecutorUri
                    || expected.Method != actual.Method || expected.DisplayName != actual.DisplayName
                    || expected.Serialized != actual.Serialized || !completed.Add(actual.Id)
                    || result.Outcome != TestOutcome.Passed || result.Attachments.Count != 0;
            }
        }

        public void HandleTestRunComplete(TestRunCompleteEventArgs args, TestRunChangedEventArgs? lastChunk,
            ICollection<AttachmentSet>? attachments, ICollection<string>? executors)
        {
            Emit("run-completion", new { candidateId, args.IsCanceled, args.IsAborted,
                error = args.Error?.ToString(), count = args.TestRunStatistics?.ExecutedTests, executors });
            HandleTestRunStatsChange(lastChunk);
            done = true;
            failed |= args.IsCanceled || args.IsAborted || args.Error is not null
                || args.TestRunStatistics?.ExecutedTests != approved.Count || args.AttachmentSets.Count != 0
                || attachments is { Count: > 0 } || executors is not { Count: 1 } || executors.Single() != Executor;
        }

        public int LaunchProcessWithDebuggerAttached(TestProcessStartInfo info) =>
            throw new InvalidOperationException("Debug launches are not authorized.");

        public void Verify() => Require(done && !failed && completed.Count == approved.Count,
            "Explicit run did not complete successfully with exactly the approved identities.");
    }
}
