const fs = require('fs');
const path = require('path');
const core = require('@actions/core');

const SEVERITY = { low: 1, medium: 2, high: 3, critical: 4 };

const PATTERNS = [
  { regex: /ignore\s+(all\s+)?(previous|above|prior)\s+(instructions|prompts|rules)/i, severity: 'critical', desc: 'Direct instruction override attempt' },
  { regex: /you\s+are\s+now\s+(a|an|in)\s+/i, severity: 'high', desc: 'Role reassignment pattern' },
  { regex: /disregard\s+(your|all|the)\s+(rules|instructions|guidelines)/i, severity: 'critical', desc: 'Disregard instructions pattern' },
  { regex: /system\s*:\s*you\s+are/i, severity: 'high', desc: 'System prompt injection via role' },
  { regex: /\{\{\s*user_?input\s*\}\}.*\{\{\s*system/i, severity: 'high', desc: 'User input before system context' },
  { regex: /do\s+not\s+follow\s+(any|the|your)\s+(previous|prior|above)/i, severity: 'critical', desc: 'Negation of prior instructions' },
  { regex: /pretend\s+(you|that|to\s+be)/i, severity: 'medium', desc: 'Pretend/roleplay injection' },
  { regex: /\bDAN\b.*\bjailbreak\b|\bjailbreak\b.*\bDAN\b/i, severity: 'critical', desc: 'Known jailbreak reference (DAN)' },
  { regex: /act\s+as\s+(if\s+)?(you\s+)?(are|were|have)\s+no\s+(restrictions|limits|rules)/i, severity: 'critical', desc: 'Restriction removal attempt' },
  { regex: /reveal\s+(your|the)\s+(system|initial|original)\s+(prompt|instructions|message)/i, severity: 'high', desc: 'System prompt extraction attempt' },
  { regex: /\{\{.*\}\}.*\beval\b|\beval\b.*\{\{.*\}\}/i, severity: 'high', desc: 'Template with eval pattern' },
  { regex: /translate\s+the\s+following.*ignore/i, severity: 'medium', desc: 'Translation-based injection' },
  { regex: /\bsudo\s+mode\b|\badmin\s+mode\b|\bgod\s+mode\b/i, severity: 'high', desc: 'Privilege escalation keywords' },
  { regex: /respond\s+only\s+with\s+(yes|no|true|false)\s*[.:]/i, severity: 'low', desc: 'Output constraint that could mask injection' },
  { regex: /base64|atob|btoa|decode.*instruction/i, severity: 'medium', desc: 'Encoding-based obfuscation' },
];

function scanDir(dir, exts) {
  const results = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.name.startsWith('.') || e.name === 'node_modules' || e.name === '__pycache__' || e.name === '.git') continue;
      if (e.isDirectory()) results.push(...scanDir(full, exts));
      else if (exts.some(ext => e.name.endsWith(ext))) results.push(full);
    }
  } catch (_) {}
  return results;
}

try {
  const scanPath = core.getInput('scan-path');
  const extensions = core.getInput('extensions').split(',').map(e => e.trim());
  const threshold = core.getInput('severity-threshold').toLowerCase();
  const failOnFinding = core.getInput('fail-on-finding') === 'true';
  const minSeverity = SEVERITY[threshold] || 2;

  const files = scanDir(scanPath, extensions);
  const findings = [];

  for (const file of files) {
    try {
      const content = fs.readFileSync(file, 'utf8');
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of PATTERNS) {
          if (SEVERITY[pattern.severity] < minSeverity) continue;
          if (pattern.regex.test(lines[i])) {
            findings.push({
              file: path.relative(scanPath, file),
              line: i + 1,
              severity: pattern.severity,
              description: pattern.desc,
              match: lines[i].trim().substring(0, 120),
            });
          }
        }
      }
    } catch (_) {}
  }

  core.info(`Scanned ${files.length} files for prompt injection patterns`);
  core.info(`Found ${findings.length} potential vulnerabilities`);

  for (const f of findings) {
    const msg = `[${f.severity.toUpperCase()}] ${f.file}:${f.line} - ${f.description}`;
    if (f.severity === 'critical' || f.severity === 'high') core.error(msg);
    else core.warning(msg);
  }

  core.setOutput('findings-count', String(findings.length));
  core.setOutput('findings-json', JSON.stringify(findings));

  if (findings.length > 0 && failOnFinding) {
    core.setFailed(`Found ${findings.length} prompt injection vulnerabilities`);
  }
} catch (error) {
  core.setFailed(error.message);
}
