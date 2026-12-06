#!/usr/bin/env node
import { main } from '../scan-rule-based.mjs';

// Menangkap interrupt (Ctrl+C) agar keluar dengan rapi
process.on('SIGINT', () => {
  console.log('\n\n👋 Scan dibatalkan. Stay secure!');
  process.exit(0);
});

main().catch((err) => {
  console.error('❌ Fatal Error:', err.message);
  process.exit(1);
});
