const input = "untrusted";
eval(input);
const child_process = require("node:child_process");
child_process.execSync(input);
const vm = require("vm");
vm.runInThisContext(input);
