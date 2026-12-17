// Issue #1187: SSRF002 — Next.js images.remotePatterns wildcard
// hostname turns the image optimizer into an open proxy.
module.exports = {
  images: {
    remotePatterns: [{ protocol: 'https', hostname: '**' }], // SSRF002
  },
};
