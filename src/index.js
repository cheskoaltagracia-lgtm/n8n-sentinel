'use strict';
// Programmatic use:
//   const { scanWorkflows } = require('n8n-sentinel');
//   const findings = scanWorkflows([workflowJson]);
const { scan, RULES } = require('./rules');
const { extractWorkflows } = require('./load');

function scanWorkflows(input, file = '<memory>') {
  const items = extractWorkflows(input).map(wf => ({ wf, file, lineOf: () => 1 }));
  return scan(items);
}

module.exports = { scanWorkflows, RULES };
