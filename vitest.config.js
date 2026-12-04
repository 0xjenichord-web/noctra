import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Flat glob: semua *.test.js langsung di tests/
    // Tidak match tests/_legacy/*.test.mjs (beda folder & ekstensi)
    include: ['tests/*.test.js'],
    exclude: [
      '**/node_modules/**',
      '**/reports/**',
      '**/fixtures/**',
      '**/public/**',
      'tests/_legacy/**'
    ],
    isolate: false,
    testTimeout: 30000
  }
});
