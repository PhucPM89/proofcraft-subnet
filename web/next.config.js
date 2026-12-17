/** @type {import('next').NextConfig} */
const circomDeps = [
  'circom2',
  '@wasmer/wasi',
  'browser-process-hrtime',
  'buffer-es6',
  'path-browserify',
  'randomfill',
  'randombytes',
  'safe-buffer',
  'is-typed-array',
  'which-typed-array',
  'available-typed-arrays',
  'possible-typed-array-names',
  'call-bind',
  'call-bind-apply-helpers',
  'es-errors',
  'function-bind',
  'es-define-property',
  'get-intrinsic',
  'es-object-atoms',
  'get-proto',
  'dunder-proto',
  'gopd',
  'has-symbols',
  'hasown',
  'math-intrinsics',
  'set-function-length',
  'define-data-property',
  'has-property-descriptors',
  'call-bound',
  'for-each',
  'is-callable',
  'has-tostringtag',
];

const nextConfig = {
  reactStrictMode: true,
  serverExternalPackages: ['circom2'],
  outputFileTracingIncludes: {
    '/api/verify-live': circomDeps.map((d) => `./node_modules/${d}/**/*`),
  },
};
module.exports = nextConfig;
