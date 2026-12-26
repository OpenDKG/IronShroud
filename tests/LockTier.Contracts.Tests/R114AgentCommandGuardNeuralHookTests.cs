// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class R114AgentCommandGuardNeuralHookTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r114-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static string? FindPython()
    {
        foreach (var candidate in new[] { "python", "python3" })
        {
            try
            {
                using var probe = Process.Start(new ProcessStartInfo(candidate, "--version")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                if (probe is not null)
                {
                    probe.WaitForExit(5000);
                    if (probe.ExitCode == 0)
                    {
                        return candidate;
                    }
                }
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
            }
        }

        return null;
    }

    [Fact]
    public async Task Neural_preexec_hook_windows_tail_normalizes_zero_width_and_rejects_junction_descriptor()
    {
        var pythonExe = FindPython();
        if (pythonExe is null)
        {
            return;
        }

        var scriptPath = Path.Combine(_tempDir.FullName, "test_r114.py");
        var helpers = "import os\nfrom pathlib import Path\n\n" +
                      AgentCommandGuard.PythonHelpers.Replace("\r\n", "\n", StringComparison.Ordinal);
        var script = helpers + """

            import json, os, shutil, subprocess, threading
            from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
            from pathlib import Path

            root = Path(os.environ['R114_TEST_ROOT'])
            recorded = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass
                def do_POST(self):
                    if self.headers.get('X-LockTier-Neural-Token') != ('a' * 64):
                        self.send_response(401)
                        self.end_headers()
                        return
                    n = int(self.headers.get('Content-Length', '0'))
                    payload = json.loads(self.rfile.read(n).decode('utf-8'))
                    recorded.append(payload)
                    text = str(payload.get('canonicalText', ''))
                    hit = ('TAIL_MARKER_R114' in text) or ('ZWMARKER_R114' in text)
                    body = json.dumps({'riskScore': 0.99 if hit else 0.01, 'family': 'credential_theft' if hit else 'benign',
                                       'highConfidence': hit, 'advisory': hit, 'concepts': [], 'latencyMs': 1}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()

            def setup(base, junction=False):
                if base.exists():
                    shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True)
                real = base / 'real_LockTier'
                real.mkdir()
                if junction:
                    if os.name == 'nt':
                        subprocess.run(['cmd', '/c', 'mklink', '/J', str(base / 'LockTier'), str(real)], check=True, capture_output=True)
                    else:
                        os.symlink(str(real), str(base / 'LockTier'))
                    target = real
                else:
                    target = base / 'LockTier'
                    target.mkdir(exist_ok=True)
                (target / 'neurald-endpoint.json').write_text(json.dumps({'port': port, 'token': 'a' * 64, 'processId': os.getpid()}), encoding='utf-8')
                os.environ['LOCALAPPDATA'] = str(base)
                os.environ.pop('XDG_DATA_HOME', None)

            base = root / 'trunc'
            setup(base)
            recorded.clear()
            r = _check_neural_preexec('echo ' + ('A' * 420) + ' TAIL_MARKER_R114', '')
            assert r is not None and r[0] == 'neural-preexec', ('truncation did not block', r)
            assert recorded and 'TAIL_MARKER_R114' in recorded[-1].get('canonicalText', ''), 'tail marker missing from neural payload'

            base = root / 'zw'
            setup(base)
            recorded.clear()
            r = _check_neural_preexec('echo ZW\u200bMARKER_R114', '')
            assert r is not None and r[0] == 'neural-preexec', ('zero-width not normalized', r)
            assert recorded and 'ZWMARKER_R114' in recorded[-1].get('canonicalText', ''), 'zero-width marker missing'

            base = root / 'junction'
            setup(base, junction=True)
            recorded.clear()
            r = _check_neural_preexec('echo TAIL_MARKER_R114', '')
            assert r is None, ('junction descriptor accepted', r)
            assert len(recorded) == 0, 'junction descriptor caused a request'
            if os.name == 'nt':
                os.rmdir(base / 'LockTier')
            else:
                os.unlink(base / 'LockTier')

            base = root / 'control'
            setup(base)
            recorded.clear()
            r = _check_neural_preexec('git status --short', '')
            assert r is None and len(recorded) == 1, ('benign control changed', r, len(recorded))
            srv.shutdown()
            srv.server_close()
            print('PY_R114_OK')
            """;

        await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add(scriptPath);
        psi.Environment["R114_TEST_ROOT"] = _tempDir.FullName;
        psi.Environment["PYTHONIOENCODING"] = "utf-8";

        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"python failed ({proc.ExitCode}): {stderr}\n{stdout}");
        Assert.Contains("PY_R114_OK", stdout, StringComparison.Ordinal);
    }
}
