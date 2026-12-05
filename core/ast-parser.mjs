import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const webTreeSitter = require('web-tree-sitter');

// Ambil class Parser dan Language dari ekspor yang tersedia
const Parser = webTreeSitter.Parser || webTreeSitter.default;
const Language = webTreeSitter.Language;

const __dirname = dirname(fileURLToPath(import.meta.url));

class ASTParser {
  constructor() {
    this.parser = null;
    this.languages = new Map();
    this.initialized = false;
  }

  async init() {
    if (this.initialized) return;
    
    // Inisialisasi modul WASM (metode statis pada class Parser)
    if (typeof Parser.init === 'function') {
      await Parser.init();
    }
    
    this.parser = new Parser();
    this.initialized = true;
  }

  async loadLanguage(langName) {
    await this.init();
    if (this.languages.has(langName)) {
      return this.languages.get(langName);
    }

    // Gunakan file WASM yang sudah ada di folder wasm/
    const wasmPath = join(__dirname, '..', 'wasm', `tree-sitter-${langName}.wasm`);
    
    // Load grammar WASM
    const lang = await Language.load(wasmPath);
    
    this.parser.setLanguage(lang);
    this.languages.set(langName, lang);
    return lang;
  }

  parse(sourceCode, langName) {
    if (!this.initialized) {
      throw new Error('Parser not initialized. Call init() first.');
    }
    if (!this.languages.has(langName)) {
      throw new Error(`Language ${langName} not loaded. Call loadLanguage() first.`);
    }
    return this.parser.parse(sourceCode);
  }
}

export const astParser = new ASTParser();
