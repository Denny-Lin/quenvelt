import {spawn} from 'node:child_process';

if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Disposable runner required');
const child = spawn('work/windows-host/bin/python', ['lab/extended_windows.py'], {
  stdio: 'inherit', env: {...process.env, WINDOWS_CHECKPOINT_NODE: process.execPath}
});
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal));
}
process.exitCode = await new Promise((resolve, reject) => {
  child.once('error', reject);
  child.once('exit', code => resolve(code ?? 1));
});
