/** @type {import('next').NextConfig} */
const nextConfig = {
  // API calls go to local FastAPI server
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: 'http://localhost:8000/api/:path*',
      },
      {
        source: '/plots/:path*',
        destination: 'http://localhost:8000/plots/:path*',
      },
    ]
  },
}

module.exports = nextConfig