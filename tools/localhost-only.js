// Preloaded into Juice Shop so this deliberately vulnerable app is reachable only from this computer.
const net = require('net')
const listen = net.Server.prototype.listen
net.Server.prototype.listen = function (port, ...rest) {
  if (typeof port !== 'number' && !/^\d+$/.test(port)) return listen.call(this, port, ...rest)
  if (typeof rest[0] === 'string') rest.shift() // drop any requested host
  return listen.call(this, Number(port), '127.0.0.1', ...rest)
}
