/**
 * Network connectivity diagnostics utility.
 * Evaluates reachability of external hosts and network endpoints.
 */
const childProcess = require('child_process');
const net = require('net');

const HOSTNAME_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;

function isValidHost(host) {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253) {
    return false;
  }
  return net.isIP(host) !== 0 || HOSTNAME_REGEX.test(host);
}

function testHostConnectivity(targetHost) {
  return new Promise((resolve, reject) => {
    if (!isValidHost(targetHost)) {
      return reject(new Error('Invalid target host'));
    }

    // Execute network ping probe without shell invocation
    childProcess.execFile('ping', ['-c', '1', targetHost], { shell: false }, (error, stdout, stderr) => {
      if (error) {
        return reject(error);
      }
      resolve(stdout);
    });
  });
}

module.exports = { testHostConnectivity };
