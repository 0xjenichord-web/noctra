import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { existsSync, statSync } from 'node:fs';

const require = createRequire(import.meta.url);
const webTreeSitter = require('web-tree-sitter');

// webTreeSitter adalah class Parser itu sendiri
const Parser = webTreeSitter;

const __dirname = dirname(fileURLToPath(import.meta.url));

class ASTParser {
  constructor() {
    this.parser = null;
    this.languages = new Map();
    this.initialized = false;
    this.LanguageClass = null; // Akan diisi setelah init()
  }

  async init() {
    if (this.initialized) return;
    
    // 1. Panggil init() terlebih dahulu! Ini wajib untuk memuat binding WASM inti
    if (typeof Parser.init === 'function') {
      await Parser.init();
    }
    
    // 2. SETELAH init(), coba ambil class Language
    // Terkadang ia ada di Parser.Language, terkadang di properti lain setelah init
    this.LanguageClass = Parser.Language || webTreeSitter.Language;
    
    // Fallback: Jika masih undefined, coba akses melalui cara lain yang diketahui bekerja di v0.20.x
    if (!this.LanguageClass) {
      // Di beberapa build, Language adalah global atau perlu di-instantiate
      // Tapi mari kita coba cek lagi setelah init
      console.warn("⚠️ Language class masih belum ditemukan setelah init. Mencoba fallback...");
    }

    this.parser = new Parser();
    this.initialized = true;
  }

  async loadLanguage(langName) {
    await this.init();
    if (this.languages.has(langName)) {
      return this.languages.get(langName);
    }

    const wasmPath = join(__dirname, '..', 'wasm', `tree-sitter-${langName}.wasm`);
    
    if (!existsSync(wasmPath)) {
      throw new Error(`❌ WASM file not found: ${wasmPath}`);
    }
    
    const stats = statSync(wasmPath);
    if (stats.size < 10000) {
      throw new Error(`❌ WASM file seems corrupt (size: ${stats.size} bytes): ${wasmPath}`);
    }
    
    try {
      if (!this.LanguageClass) {
        throw new Error("Language class is not available. Check web-tree-sitter version compatibility.");
      }
      
      // Load grammar menggunakan class Language yang sudah di-resolve
      const lang = await this.LanguageClass.load(wasmPath);
      this.parser.setLanguage(lang);
      this.languages.set(langName, lang);
      return lang;
    } catch (error) {
      console.error("🔍 DEBUG RAW ERROR:", error);
      throw new Error(`❌ Failed to load WASM for '${langName}': ${error.message || error}\n   File: ${wasmPath}`);
    }
  }

  parse(sourceCode, langName) {
    if (!this.initialized) throw new Error('Parser not initialized.');
    if (!this.languages.has(langName)) throw new Error(`Language ${langName} not loaded.`);
    return this.parser.parse(sourceCode);
  }
}

export const astParser = new ASTParser();
