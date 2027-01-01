/**
 * For what a click or a key does: ssr.ts renders markup and runs no handler. `bundleForBrowser`
 * compiles an entry module and the components it imports for the browser with Bun.build, which keeps
 * that build apart from the server compile ssr.ts registers for the same files. Import the result
 * while a happy-dom window is registered.
 */
import { compile, compileModule, preprocess } from 'svelte/compiler';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

const stripTypes = (source: string) => new Bun.Transpiler({ loader: 'ts', trimUnusedImports: false }).transformSync(source);

const svelteForBrowser: import('bun').BunPlugin = {
  name: 'svelte-browser-components',
  setup(build) {
    // No router here: the SvelteKit modules do nothing.
    build.onResolve({ filter: /^\$app\// }, ({ path }) => ({ path, namespace: 'app' }));
    build.onLoad({ filter: /.*/, namespace: 'app' }, () => ({
      loader: 'js',
      contents:
        'export const goto = async () => {}; export const beforeNavigate = () => {}; export const resolve = (path) => path; export const asset = (file) => file;' +
        'export const afterNavigate = () => {}; export const replaceState = () => {};' +
        'export const page = { params: { id: "p1" }, url: new URL("http://localhost/projects/p1") }; export const dev = false;',
    }));
    build.onLoad({ filter: /\.svelte$/ }, async ({ path }) => {
      const pre = await preprocess(
        await Bun.file(path).text(),
        { script: ({ content, attributes }) => (attributes.lang === 'ts' ? { code: stripTypes(content) } : undefined) },
        { filename: path },
      );
      return { contents: compile(pre.code, { filename: path, generate: 'client', css: 'external', dev: false }).js.code, loader: 'js' };
    });
    build.onLoad({ filter: /\.svelte\.[jt]s$/ }, async ({ path }) => {
      const source = stripTypes(await Bun.file(path).text());
      return { contents: compileModule(source, { filename: path, generate: 'client', dev: false }).js.code, loader: 'js' };
    });
    build.onLoad({ filter: /\.css$/ }, () => ({ contents: '', loader: 'js' }));
  },
};

export async function bundleForBrowser<T>(entry: string): Promise<T> {
  const built = await Bun.build({ entrypoints: [entry], target: 'browser', conditions: ['browser'], plugins: [svelteForBrowser] });
  if (!built.success) throw new AggregateError(built.logs, `cannot build ${entry}`);
  const file = join(tmpdir(), `wafio-dom-${process.pid}-${basename(entry)}.mjs`);
  await Bun.write(file, built.outputs[0]);
  try {
    return (await import(file)) as T;
  } finally {
    await Bun.file(file).delete();
  }
}
