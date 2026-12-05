import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as yaml from 'js-yaml'; // <-- PERBAIKAN: Gunakan import * as

/**
 * Load semua rule dari folder rules/
 */
export async function loadRules(rulesDir = 'rules') {
  const rules = [];
  if (!existsSync(rulesDir)) return rules;

  const ruleFolders = readdirSync(rulesDir).filter(f => {
    const fullPath = join(rulesDir, f);
    return statSync(fullPath).isDirectory();
  });

  for (const folder of ruleFolders) {
    const ruleFile = join(rulesDir, folder, 'rule.yaml');
    if (!existsSync(ruleFile)) continue;

    try {
      const content = readFileSync(ruleFile, 'utf-8');
      const rule = yaml.load(content); // <-- Gunakan yaml.load()
      
      if (rule?.id && rule?.severity && rule?.pattern) {
        rules.push(rule);
      }
    } catch (error) {
      console.error(`❌ Failed to load rule ${folder}:`, error.message);
    }
  }
  return rules;
}
