using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using WindowRunner.Sem;
using Xunit;

namespace WindowRunner.Sem.Tests;

/// <summary>
/// R3 INDEPENDENT REVIEW PROBES (reviewer scaffolding; lives only in the reviewer's scratch
/// copy of adc5174, never in the repository). Every probe is inert unless its R3_* environment
/// switch is set, so the repository's own suite is unaffected.
/// </summary>
public class R3Probes
{
    private static string? Env(string name) => Environment.GetEnvironmentVariable(name);

    private static SemTrustConfig ReadTrustAnchor(string path)
    {
        var node = JsonNode.Parse(File.ReadAllText(path))
            ?? throw new InvalidOperationException("trust anchor file is not JSON");
        return new SemTrustConfig(
            node["key_id"]!.GetValue<string>(),
            node["public_key"]!.GetValue<string>(),
            node["public_key_sha256"]?.GetValue<string>());
    }

    private static string Describe(IdentityClientException error) =>
        $"Kind={error.Kind} Code={error.Code} Status={error.Status} Message={JsonSerializer.Serialize(error.Message)}";

    private static string[] IdentityFiles(string dir) =>
        Directory.Exists(dir)
            ? [.. Directory.GetFiles(dir).Select(Path.GetFileName).OfType<string>().Order(StringComparer.Ordinal)]
            : [];

    private static void WriteEvidence(string name, JsonObject body)
    {
        var dir = Env("R3_EVIDENCE_DIR") ?? Path.GetTempPath();
        Directory.CreateDirectory(dir);
        body["utc"] = DateTime.UtcNow.ToString("O");
        body["probe"] = name;
        File.WriteAllText(Path.Combine(dir, name + ".json"), body.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    // -----------------------------------------------------------------------
    // PROBE 1 — key rotation with a lost response, against a REAL sem-server through
    // the reviewer's drop proxy (SEM commits, the response is withheld).
    // -----------------------------------------------------------------------
    [Fact]
    public async Task r3_rotation_lost_response_against_real_sem()
    {
        if (Env("R3_LIVE") is null)
        {
            return; // inert
        }

        var identityDir = Env("R3_IDENTITY_DIR")!;
        if (Directory.Exists(identityDir))
        {
            Directory.Delete(identityDir, recursive: true); // fresh identity per run
        }
        var config = new RunnerSemConfig(
            1,
            Env("R3_ORIGIN")!,
            Env("R3_AUTHORITY")!,
            ReadTrustAnchor(Env("R3_SERVICE_KEY_PATH")!),
            identityDir,
            30,
            null,
            AllowInsecureTransport: true);
        var evidence = new JsonObject
        {
            ["origin"] = config.SemOrigin,
            ["authority"] = config.Authority,
            ["steps"] = new JsonArray(),
        };
        var steps = (JsonArray)evidence["steps"]!;
        void Step(string description, params (string Key, JsonNode? Value)[] facts)
        {
            var node = new JsonObject { ["step"] = description };
            foreach (var (key, value) in facts)
            {
                node[key] = value;
            }
            steps.Add(node);
            Console.WriteLine($"[R3] {description} " + node.ToJsonString());
        }

        var store = IdentityStore.Open(identityDir);
        using var client = new SemIdentityClient(config, store);

        // 1. Real enrollment.
        var enrolled = await client.EnrollAsync(Env("R3_ENROLLMENT_CODE")!);
        Step("enroll",
            ("key_version", enrolled.KeyVersion),
            ("files", new JsonArray(IdentityFiles(identityDir).Select(f => (JsonNode?)f).ToArray())));

        // 2. Real authentication with key v.
        var first = await client.AuthenticateAsync(3);
        Step("authenticate_before_rotation", ("assertion_id", first.AssertionId),
            ("local_key_version", client.GetStoredIdentity()!.KeyVersion));

        // 3. Rotation while the proxy withholds SEM's committed response.
        string rotationError;
        try
        {
            var rotated = await client.RotateAsync(3);
            rotationError = $"NO ERROR (key_version={rotated.KeyVersion}, replay={rotated.Replay})";
        }
        catch (IdentityClientException error)
        {
            rotationError = Describe(error);
        }
        Step("rotate_with_lost_response",
            ("error", rotationError),
            ("local_key_version_after", client.GetStoredIdentity()!.KeyVersion),
            ("rotation_pending_after", store.LoadRotationPending() is null ? "ABSENT (pending private key deleted)" : "present"),
            ("files_after", new JsonArray(IdentityFiles(identityDir).Select(f => (JsonNode?)f).ToArray())),
            ("status_after", client.Status().ToString()));

        // 4. Can the runner still authenticate after the failed rotation?
        string authAfter;
        try
        {
            var again = await client.AuthenticateAsync(3);
            authAfter = $"NO ERROR (assertion {again.AssertionId})";
        }
        catch (IdentityClientException error)
        {
            authAfter = Describe(error);
        }
        Step("authenticate_after_failed_rotation", ("error", authAfter));

        // 5. Operator re-runs rotate: what does the resumed rotation do now?
        string rerun;
        try
        {
            var again = await client.RotateAsync(3);
            rerun = $"NO ERROR (key_version={again.KeyVersion}, replay={again.Replay})";
        }
        catch (IdentityClientException error)
        {
            rerun = Describe(error);
        }
        Step("rotate_rerun_after_failure", ("error", rerun),
            ("local_key_version_final", client.GetStoredIdentity()!.KeyVersion));

        WriteEvidence("win-rotation-lost-response", evidence);
    }

    // -----------------------------------------------------------------------
    // PROBE 2 — control: identical flow WITHOUT the fault (proxy in pass-through mode).
    // -----------------------------------------------------------------------
    [Fact]
    public async Task r3_rotation_control_without_fault()
    {
        if (Env("R3_LIVE_CONTROL") is null)
        {
            return; // inert
        }

        var identityDir = Env("R3_IDENTITY_DIR")!;
        if (Directory.Exists(identityDir))
        {
            Directory.Delete(identityDir, recursive: true);
        }
        var config = new RunnerSemConfig(
            1, Env("R3_ORIGIN")!, Env("R3_AUTHORITY")!, ReadTrustAnchor(Env("R3_SERVICE_KEY_PATH")!),
            identityDir, 30, null, AllowInsecureTransport: true);
        var evidence = new JsonObject { ["steps"] = new JsonArray() };
        var steps = (JsonArray)evidence["steps"]!;
        var store = IdentityStore.Open(identityDir);
        using var client = new SemIdentityClient(config, store);

        var enrolled = await client.EnrollAsync(Env("R3_ENROLLMENT_CODE")!);
        await client.AuthenticateAsync(3);
        var before = client.GetStoredIdentity()!.KeyVersion;
        var rotated = await client.RotateAsync(3);
        var after = client.GetStoredIdentity()!.KeyVersion;
        var reauth = await client.AuthenticateAsync(3);
        steps.Add(new JsonObject
        {
            ["step"] = "control_enroll_auth_rotate_reauth",
            ["enrolled_key_version"] = enrolled.KeyVersion,
            ["key_version_before_rotation"] = before,
            ["rotated_to"] = rotated.KeyVersion,
            ["local_key_version_after"] = after,
            ["reauth_assertion"] = reauth.AssertionId,
            ["rotation_pending_after"] = store.LoadRotationPending() is null ? "absent" : "present",
        });
        WriteEvidence("win-rotation-control", evidence);
    }

    // -----------------------------------------------------------------------
    // PROBE 3 — error.code reaches the exception message unsanitized (R2 sanitized detail only).
    // -----------------------------------------------------------------------
    [WindowsFact]
    public void r3_error_code_and_other_fields_forgery()
    {
        var results = new JsonArray();
        foreach (var (label, error) in new (string, JsonObject)[]
                 {
                     ("code_crlf", new JsonObject { ["code"] = "X\r\n[FAKE] enrolled: computer_id=deadbeef runner_id=cafe key_version=99", ["class"] = "protocol", ["detail"] = "legit", ["retryable"] = false }),
                     ("code_ansi", new JsonObject { ["code"] = "\u001b[31mRED\u001b[0m\u0008\u0008ok", ["class"] = "protocol", ["detail"] = "legit" }),
                     ("detail_crlf_control", new JsonObject { ["code"] = "CODE_UNKNOWN", ["class"] = "protocol", ["detail"] = "line1\r\nline2\t\u001b[2J" }),
                     ("class_crlf", new JsonObject { ["code"] = "CODE_UNKNOWN", ["class"] = "proto\r\n[FAKE] col", ["detail"] = "legit" }),
                 })
        {
            using var temp = new TempDirectory();
            var store = IdentityStore.Open(temp.Sub("identity"));
            store.SaveIdentity(SemTestKit.FixtureIdentity()); // a registration must exist, or no request is sent
            using var sem = new FakeSemHandler(_ => SemTestKit.Json(HttpStatusCode.BadRequest, new JsonObject { ["error"] = error }));
            using var client = new SemIdentityClient(SemTestKit.FixtureConfig(), store, handler: sem);
            try
            {
                client.AuthenticateAsync(3).GetAwaiter().GetResult();
                results.Add(new JsonObject { ["case"] = label, ["outcome"] = "no error" });
            }
            catch (IdentityClientException ex)
            {
                var message = ex.Message;
                results.Add(new JsonObject
                {
                    ["case"] = label,
                    ["message_json"] = JsonSerializer.Serialize(message),
                    ["message_has_crlf"] = message.Contains("\r") || message.Contains("\n"),
                    ["message_has_esc"] = message.Contains("\u001b"),
                    ["message_has_other_control"] = message.Any(ch => char.IsControl(ch)),
                });
            }
        }
        WriteEvidence("win-error-forgery", new JsonObject { ["results"] = results });
    }

    // -----------------------------------------------------------------------
    // PROBE 4 — authority/origin acceptance matrix (same input file for every implementation).
    // -----------------------------------------------------------------------
    [WindowsFact]
    public void r3_authority_origin_matrix()
    {
        var inputFile = Env("R3_MATRIX_INPUT");
        if (inputFile is null)
        {
            return; // inert
        }
        using var temp = new TempDirectory();
        var trust = SemTestKit.FixtureTrust();
        var results = new JsonArray();
        foreach (var node in (JsonArray)JsonNode.Parse(File.ReadAllText(inputFile))!)
        {
            var origin = node!["origin"]!.GetValue<string>();
            var authority = node["authority"]!.GetValue<string>();
            string validate = "ok", clientNew = "ok";
            try
            {
                new RunnerSemConfig(1, origin, authority, trust, temp.Sub("identity"), 30, null, true).Validate();
            }
            catch (IdentityClientException ex)
            {
                validate = ex.Kind + ": " + FirstLine(ex.Message);
            }
            if (validate == "ok")
            {
                try
                {
                    using var client = new SemIdentityClient(
                        new RunnerSemConfig(1, origin, authority, trust, temp.Sub("identity"), 30, null, true),
                        IdentityStore.Open(temp.Sub("identity")));
                }
                catch (IdentityClientException ex)
                {
                    clientNew = ex.Kind + ": " + FirstLine(ex.Message);
                }
            }
            else
            {
                clientNew = "n/a (Validate rejected)";
            }
            results.Add(new JsonObject { ["id"] = node["id"]!.DeepClone(), ["origin"] = origin, ["authority"] = authority, ["validate"] = validate, ["client_new"] = clientNew });
        }
        File.WriteAllText(Env("R3_MATRIX_OUTPUT")!, results.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));

        static string FirstLine(string message)
        {
            var text = message.Replace("\r", "\\r").Replace("\n", "\\n");
            return text.Length > 160 ? text[..160] : text;
        }
    }
}

public sealed class R3ProbesPart2
{
    private static string? Env(string name) => Environment.GetEnvironmentVariable(name);

    /// Restart recovery: a NEW runner process loads the persisted identity and
    /// authenticates against a RESTARTED real sem-server.
    [WindowsFact]
    public async Task r3_recovery_after_sem_restart()
    {
        if (Env("R3_RECOVERY") is null)
        {
            return; // inert
        }
        var identityDir = Env("R3_IDENTITY_DIR")!;
        var node = JsonNode.Parse(File.ReadAllText(Env("R3_SERVICE_KEY_PATH")!))!;
        var config = new RunnerSemConfig(1, Env("R3_ORIGIN")!, Env("R3_AUTHORITY")!,
            new SemTrustConfig(node["key_id"]!.GetValue<string>(), node["public_key"]!.GetValue<string>()), identityDir, 30, null, AllowInsecureTransport: true);
        var store = IdentityStore.Open(identityDir);
        var before = store.LoadIdentity()!;
        using var client = new SemIdentityClient(config, store);
        var assertion = await client.AuthenticateAsync(3);
        var evidence = new JsonObject
        {
            ["step"] = "new_process_loads_persisted_identity_and_authenticates_after_sem_restart",
            ["stored_key_version"] = before.KeyVersion,
            ["assertion_id"] = assertion.AssertionId,
            ["files"] = new JsonArray(Directory.GetFiles(identityDir).Select(Path.GetFileName).OfType<string>().Select(f => (JsonNode?)f).ToArray()),
        };
        evidence["utc"] = DateTime.UtcNow.ToString("O");
        evidence["probe"] = "win-recovery-after-sem-restart";
        File.WriteAllText(Path.Combine(Env("R3_EVIDENCE_DIR")!, "win-recovery-after-sem-restart.json"), evidence.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("[R3] " + evidence.ToJsonString());
    }
}
