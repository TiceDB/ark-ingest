// Reads files written by arkime-pcap with the UNMODIFIED Arkime viewer code:
//   - viewer/pcap.js Pcap.open()/readPacket() for every packet position
//   - viewer/db.js fixPacketPos (extracted verbatim from source) for gap0 and localIndex
// Usage: node viewer_compat.js manifest.json   (cwd: <arkime>/viewer)
'use strict';

const fs = require('fs');
const path = require('path');

const manifest = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const arkimeDir = manifest.arkimeDir;
const Pcap = require(path.join(arkimeDir, 'viewer', 'pcap.js'));

// Pull fixPacketPos out of viewer/db.js unchanged and bind its free variables.
const dbSrc = fs.readFileSync(path.join(arkimeDir, 'viewer', 'db.js'), 'utf8');
const start = dbSrc.indexOf('async function fixPacketPos');
const end = dbSrc.indexOf('async function fixFileIds');
if (start < 0 || end < start) { throw new Error('fixPacketPos not found in db.js'); }
const fileInfos = new Map();
// node 'testidx': the same files, but with packetPosEncoding localIndex + indexFilename
const Db = {
  fileIdToFile: async (node, num) => {
    const info = fileInfos.get(num);
    if (node !== 'testidx') { return info; }
    return Object.assign({}, info, { packetPosEncoding: 'localIndex', indexFilename: manifest.indexFiles[num] });
  },
  isLocalView: async () => true
};
// the viewer's own `async` library (localIndex decoding uses async.forEachOfSeries)
const asyncLib = require(require.resolve('async', { paths: [path.join(arkimeDir, 'viewer')] }));
const fixPacketPos = new Function('Db', 'internals', 'async', 'fs',
  dbSrc.slice(start, end) + '\nreturn fixPacketPos;')(Db, { debug: 0 }, asyncLib, fs);

let failures = 0;
function fail (msg) { failures++; if (failures < 20) { console.log('FAIL', msg); } }

async function main () {
  const pcaps = new Map();
  for (const f of manifest.files) {
    const info = f.info;
    fileInfos.set(info.num, info);
    const pcap = new Pcap(`test:${info.num}`);
    pcap.open(info);
    pcaps.set(info.num, pcap);
    if (pcap.linkType !== 1) { fail(`${f.mode} linkType ${pcap.linkType}`); }
    if (f.mode.startsWith('short') !== (pcap.shortHeader !== undefined)) { fail(`${f.mode} shortHeader ${pcap.shortHeader}`); }
    let ok = 0;
    for (const p of f.packets) {
      const buf = await pcap.readPacket(p.pos);
      if (!buf || !buf.equals(Buffer.from(p.hex, 'hex'))) {
        fail(`${f.mode} pos ${p.pos} got ${buf ? buf.length : buf} want ${p.hex.length / 2}`);
      } else {
        ok++;
      }
    }
    console.log(`${f.mode.padEnd(9)} ${info.name.split('/').pop().padEnd(16)} ` +
      `encoding=${info.encoding ?? 'normal'} compression=${info.compression ?? 'none'} ` +
      `bits=${info.uncompressedBits ?? '-'} packets ok ${ok}/${f.packets.length}`);
  }

  // gap0 session spanning all files, decoded by the viewer's own code
  const fields = { node: 'test', packetPos: manifest.session.packetPos.slice() };
  await fixPacketPos(fields);
  if (JSON.stringify(fields.packetPos) !== JSON.stringify(manifest.session.expected)) {
    fail('fixPacketPos decode mismatch');
  }
  let file = 0; let idx = 0; let ok = 0;
  for (const v of fields.packetPos) {
    if (v < 0) { file = -v; continue; }
    const [efile, epos, ehex] = manifest.session.records[idx++];
    const buf = await pcaps.get(file).readPacket(v);
    if (efile !== file || epos !== v || !buf || !buf.equals(Buffer.from(ehex, 'hex'))) {
      fail(`session packet ${idx} file ${file} pos ${v}`);
    } else {
      ok++;
    }
  }
  console.log(`gap0 session: ${manifest.session.packetPos.length} encoded values -> ${ok}/${manifest.session.records.length} packets ok`);

  // localPcapIndex sessions: [-file, offset, length] triples resolved through the index files
  for (const [si, s] of manifest.indexSessions.entries()) {
    const f2 = { node: 'testidx', packetPos: s.packetPos.slice() };
    await fixPacketPos(f2);
    if (JSON.stringify(f2.packetPos) !== JSON.stringify(s.expected)) {
      fail(`localIndex session ${si} decode mismatch`);
    }
    let file2 = 0; let idx2 = 0; let ok2 = 0;
    for (const v of f2.packetPos) {
      if (v < 0) { file2 = -v; continue; }
      const [efile, epos, ehex] = s.records[idx2++];
      const buf = await pcaps.get(file2).readPacket(v);
      if (efile !== file2 || epos !== v || !buf || !buf.equals(Buffer.from(ehex, 'hex'))) {
        fail(`localIndex session ${si} packet ${idx2} file ${file2} pos ${v}`);
      } else {
        ok2++;
      }
    }
    console.log(`localIndex session ${si}: ${s.packetPos.length / 3} index runs -> ${ok2}/${s.records.length} packets ok`);
  }

  if (failures) {
    console.log(`FAILED ${failures}`);
    process.exit(1);
  }
  console.log('ALL OK');
  process.exit(0);
}

main().catch((e) => { console.log(e); process.exit(1); });
