// A minimal server of Stress.Lookup: @grpc/grpc-js.
'use strict';
const fs = require('fs');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');

const { stress } = grpc.loadPackageDefinition(
  protoLoader.loadSync(process.env.STRESS_PROTO, { keepCase: true, defaults: true }));
const [port, bookFile] = process.argv.slice(2);
const rows = fs.readFileSync(bookFile, 'utf8').split('\n')
  .filter((line) => line && line[0] !== '#').map((line) => line.split('\t'));

function lookup(call) {
  const q = call.request;
  for (const r of rows) {
    if ((q.first_name && q.first_name.toLowerCase() !== r[0].toLowerCase()) ||
        (q.last_name && q.last_name.toLowerCase() !== r[1].toLowerCase())) continue;
    call.write({ first_name: r[0], last_name: r[1], street: r[2], city: r[3],
      state: r[4], zip: r[5], phone: r[6] });
  }
  call.end();
}

const server = new grpc.Server();
server.addService(stress.Stress.service, { Lookup: lookup });
server.bindAsync(`127.0.0.1:${port}`, grpc.ServerCredentials.createInsecure(), (err) => {
  if (err) throw err;
});
