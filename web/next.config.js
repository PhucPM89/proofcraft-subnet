/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  serverExternalPackages: ['circom2'],
  outputFileTracingIncludes: {
    '/api/verify-live': ['./node_modules/circom2/**/*'],
  },
};
module.exports = nextConfig;
