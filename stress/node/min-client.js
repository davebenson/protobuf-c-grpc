// A minimal client of Stress.Lookup: one lookup, its records printed.
'use strict';
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');

const { stress } = grpc.loadPackageDefinition(
  protoLoader.loadSync(process.env.STRESS_PROTO, { keepCase: true, defaults: true }));
const [port, first, last] = process.argv.slice(2);
const client = new stress.Stress(`127.0.0.1:${port}`, grpc.credentials.createInsecure());
const stream = client.Lookup({ first_name: first, last_name: last });
stream.on('data', (a) => console.log(
  `${a.first_name} ${a.last_name}, ${a.street}, ${a.city} ${a.state} ${a.zip}, ${a.phone}`));
stream.on('error', (err) => {
  console.error(`lookup failed: ${err.message}`);
  process.exitCode = 1;
});
stream.on('status', () => client.close());
