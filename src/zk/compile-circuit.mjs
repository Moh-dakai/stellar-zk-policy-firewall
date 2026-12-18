import { compile_program, createFileManager } from '@noir-lang/noir_wasm';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, '../..');
export const CIRCUIT_DIR = path.join(PROJECT_ROOT, 'circuits', 'agent_policy');
export const ARTIFACT_PATH = path.join(PROJECT_ROOT, 'artifacts', 'agent_policy.json');

/**
 * Compile the Noir `agent_policy` circuit via `@noir-lang/noir_wasm`
 * and cache the compiled artifact to `artifacts/agent_policy.json`.
 */
export async function compileAgentPolicyCircuit({ force = false } = {}) {
  if (!force) {
    try {
      const cached = await fs.readFile(ARTIFACT_PATH, 'utf8');
      return JSON.parse(cached);
    } catch {
      // Cache miss; compile from source below.
    }
  }

  const fm = createFileManager(CIRCUIT_DIR);
  const origReaddir = fm.readdir.bind(fm);
  fm.readdir = async (dir, opts) =>
    (await origReaddir(dir, opts)).map((file) => file.replaceAll('/', path.sep));

  const compiled = await compile_program(fm);
  await fs.mkdir(path.dirname(ARTIFACT_PATH), { recursive: true });
  await fs.writeFile(ARTIFACT_PATH, JSON.stringify(compiled.program, null, 2), 'utf8');
  return compiled.program;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const force = process.argv.includes('--force');
  const start = Date.now();
  const program = await compileAgentPolicyCircuit({ force });
  console.log(
    `Compiled Noir circuit "agent_policy" in ${Date.now() - start}ms -> ${ARTIFACT_PATH} (bytecode=${program.bytecode.length} chars)`,
  );
}
