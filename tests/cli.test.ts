import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function createBufferedIo(cwd = REPO_ROOT) {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      stdout: (text: string) => {
        stdout += text;
      },
      stderr: (text: string) => {
        stderr += text;
      },
      cwd,
    },
    getStdout: () => stdout,
    getStderr: () => stderr,
  };
}

describe('next-rsc-guard CLI', () => {
  it('prints help and version cleanly with exit code 0', async () => {
    const helpBuf = createBufferedIo();
    expect(await runCli(['--help'], helpBuf.io)).toBe(0);
    expect(helpBuf.getStdout()).toContain('next-rsc-guard scan');

    const verBuf = createBufferedIo();
    expect(await runCli(['--version'], verBuf.io)).toBe(0);
    expect(verBuf.getStdout().trim()).toBe('0.1.0');
  });

  it('scans vulnerable-app as JSON with exit 0 when --fail-on is omitted', async () => {
    const buf = createBufferedIo();
    const code = await runCli(
      ['scan', 'fixtures/vulnerable-app', '--format', 'json'],
      buf.io,
    );

    expect(code).toBe(0);
    expect(buf.getStderr()).toBe('');
    const parsed = JSON.parse(buf.getStdout()) as {
      summary: { total: number; bySeverity: { critical: number } };
    };
    expect(parsed.summary.total).toBeGreaterThan(0);
    expect(parsed.summary.bySeverity.critical).toBeGreaterThan(0);
  });

  it('exits 1 when --fail-on threshold is met and 0 on safe-app', async () => {
    const critBuf = createBufferedIo();
    expect(
      await runCli(['scan', 'fixtures/vulnerable-app', '--fail-on', 'critical'], critBuf.io),
    ).toBe(1);

    const highBuf = createBufferedIo();
    expect(
      await runCli(['scan', 'fixtures/vulnerable-app', '--fail-on=high'], highBuf.io),
    ).toBe(1);

    const safeBuf = createBufferedIo();
    expect(
      await runCli(
        ['scan', 'fixtures/safe-app', '--format', 'markdown', '--fail-on', 'medium'],
        safeBuf.io,
      ),
    ).toBe(0);
    expect(safeBuf.getStdout()).toContain('No RSC boundary or Server Action violations detected.');
  });

  it('exits 2 on invalid arguments or missing directory', async () => {
    const badCmd = createBufferedIo();
    expect(await runCli(['unknown'], badCmd.io)).toBe(2);
    expect(badCmd.getStderr()).toContain('Unknown command');

    const badFmt = createBufferedIo();
    expect(await runCli(['scan', 'fixtures/safe-app', '--format', 'xml'], badFmt.io)).toBe(2);

    const badDir = createBufferedIo();
    expect(await runCli(['scan', 'fixtures/does-not-exist'], badDir.io)).toBe(2);
  });
});
