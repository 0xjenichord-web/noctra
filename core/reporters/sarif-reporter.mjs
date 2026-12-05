import { realpathSync } from 'node:fs';

export function toSarif(findings, projectRoot) {
  // Normalisasi path agar relatif terhadap root proyek (standar SARIF)
  const normalizedRoot = realpathSync(projectRoot).replace(/\\/g, '/');
  
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "Noctra SAST",
          version: "3.0.0-alpha",
          informationUri: "https://github.com/0xjenichord-web/noctra",
          rules: [...new Set(findings.map(f => ({
            id: f.rule,
            shortDescription: { text: f.message.substring(0, 50) + '...' },
            helpUri: `https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-', '')}.html`
          })))]
        }
      },
      results: findings.map(f => ({
        ruleId: f.rule,
        level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
        message: { text: f.message },
        locations: [{
          physicalLocation: {
            artifactLocation: { 
              uri: f.file.replace(normalizedRoot + '/', '').replace(/\\/g, '/') 
            },
            region: { 
              startLine: f.line,
              startColumn: 1
            }
          }
        }]
      }))
    }]
  };
}
