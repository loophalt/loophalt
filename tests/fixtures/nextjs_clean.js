// Issue #1187: SSRF002 safe counterparts (must stay silent) —
// named hostnames and a wildcard scoped to a real domain.
module.exports = {
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: 'images.example.com' },
      { protocol: 'https', hostname: '*.example.com' },
    ],
  },
};
// remotePatterns: [{ hostname: '**' }]
const note = "remotePatterns: [{ hostname: '**' }]";
const other = { hostname: '**' };
