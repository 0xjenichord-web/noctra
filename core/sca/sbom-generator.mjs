import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export function generateSBOM(projectPath) {
  const sbom = { components: [], vulnerabilities: [] };
  
  // 1. Check Node.js (package.json)
  const pkgPath = join(projectPath, 'package.json');
  if (existsSync(pkgPath)) {
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
    sbom.components.push({ name: pkg.name, version: pkg.version, type: 'npm' });
    
    // Mock CVE check untuk demonstrasi (di produksi, ini hit API ke GitHub Advisory)
    if (pkg.dependencies) {
      for (const [dep, ver] of Object.entries(pkg.dependencies)) {
        if (dep === 'lodash' && ver.includes('4.17.15')) {
          sbom.vulnerabilities.push({
            component: dep,
            version: ver,
            cve: 'CVE-2021-23337',
            severity: 'HIGH',
            description: 'Command Injection in lodash'
          });
        }
      }
    }
  }

  // 2. Check Go (go.mod)
  const goModPath = join(projectPath, 'go.mod');
  if (existsSync(goModPath)) {
    const goMod = readFileSync(goModPath, 'utf-8');
    const moduleMatch = goMod.match(/^module\s+(.+)$/m);
    if (moduleMatch) {
      sbom.components.push({ name: moduleMatch[1], version: 'latest', type: 'go' });
    }
  }

  return sbom;
}
