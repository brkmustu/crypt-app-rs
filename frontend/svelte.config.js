import adapter from '@sveltejs/adapter-static';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  kit: {
    adapter: adapter({
      pages: 'build',
      assets: 'build',
      fallback: 'index.html',
      precompress: false,
      strict: true
    }),
    csp: {
      mode: 'hash',
      directives: {
        'default-src': ['self'],
        'script-src': ['self', 'wasm-unsafe-eval'],
        'worker-src': ['self', 'blob:'],
        'style-src': ['self', 'unsafe-inline'],
        'img-src': ['self', 'data:'],
        'connect-src': [
          'self',
          'ws://localhost',
          'wss://localhost',
          'http://localhost',
          'https://localhost',
          'ws://127.0.0.1',
          'wss://127.0.0.1',
          'http://127.0.0.1',
          'https://127.0.0.1'
        ],
        'base-uri': ['self'],
        'form-action': ['self']
      }
    }
  }
};

export default config;
