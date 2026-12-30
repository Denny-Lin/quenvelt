import {realpath} from 'node:fs/promises';
import {resolve, sep} from 'node:path';
import {DefaultArtifactClient} from '../../work/checkpoint-tools/node_modules/@actions/artifact/lib/artifact.js';

if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('Disposable runner required');
const root = await realpath(resolve('work/extended'));
const files = await Promise.all(process.argv.slice(3).map(path => realpath(path)));
if (files.length !== 2 || files.some(path => !path.startsWith(root + sep))) {
  throw new Error('Only the named checkpoint pair can be published');
}
if (!files.some(path => path.endsWith('/windows-screen.ppm')) ||
    !files.some(path => path.endsWith('/windows-checkpoint.json'))) {
  throw new Error('Unexpected checkpoint file');
}
const result = await new DefaultArtifactClient().uploadArtifact(process.argv[2], files, root, {
  retentionDays: 1, compressionLevel: 6
});
console.log('WINDOWS_CHECKPOINT_ARTIFACT ' + JSON.stringify({id: result.id, digest: result.digest}));
