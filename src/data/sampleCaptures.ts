import {
  buildArpFrame,
  buildDnsQueryPayload,
  buildDnsResponsePayload,
  buildHttpBytes,
  buildIcmpEcho,
  buildTcpFrame,
  buildTlsAppData,
  buildTlsClientHello,
  buildTlsServerHello,
  buildUdpFrame,
  PcapPacketSpec,
  serializePcap,
} from '../engine/pcapBuilder';
import { CaptureScenario } from '../types/packet';

const BASE_TS = 1765468800; // 2025-12-11T16:00:00Z

function buildCase01(): Uint8Array {
  const clientMac = '00:1b:63:84:45:e6';
  const gwMac = '00:0c:29:a1:77:01';
  const clientIp = '192.168.10.42';
  const dnsIp = '192.168.10.2';
  const srvIp = '10.20.4.15';

  const specs: PcapPacketSpec[] = [
    {
      offsetSec: 0.0,
      bytes: buildUdpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: dnsIp,
        srcPort: 53412,
        dstPort: 53,
        payload: buildDnsQueryPayload(0x4b12, 'portal.corp-internal.local'),
      }),
    },
    {
      offsetSec: 0.0042,
      bytes: buildUdpFrame({
        srcMac: gwMac,
        dstMac: clientMac,
        srcIp: dnsIp,
        dstIp: clientIp,
        srcPort: 53,
        dstPort: 53412,
        payload: buildDnsResponsePayload(0x4b12, 'portal.corp-internal.local', srvIp),
      }),
    },
    // TCP 3-way handshake
    {
      offsetSec: 0.0085,
      bytes: buildTcpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 51422,
        dstPort: 80,
        seq: 1000,
        ack: 0,
        flags: 0x02,
      }),
    },
    {
      offsetSec: 0.0118,
      bytes: buildTcpFrame({
        srcMac: gwMac,
        dstMac: clientMac,
        srcIp: srvIp,
        dstIp: clientIp,
        srcPort: 80,
        dstPort: 51422,
        seq: 5000,
        ack: 1001,
        flags: 0x12,
      }),
    },
    {
      offsetSec: 0.0124,
      bytes: buildTcpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 51422,
        dstPort: 80,
        seq: 1001,
        ack: 5001,
        flags: 0x10,
      }),
    },
  ];

  const httpGet =
    'GET /login HTTP/1.1\r\nHost: portal.corp-internal.local\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n';
  const httpGetOk =
    'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 42\r\n\r\n<form action="/api/auth" method="POST">';
  const httpPostBody = 'username=m.chen&password=Winter2026!Vault';
  const httpPost =
    `POST /api/auth HTTP/1.1\r\nHost: portal.corp-internal.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${httpPostBody.length}\r\n\r\n${httpPostBody}`;
  const httpPostResp =
    'HTTP/1.1 200 OK\r\nSet-Cookie: session_id=9f8a7b6c5d4e; Path=/\r\nContent-Type: application/json\r\n\r\n{"status":"authenticated","role":"admin"}';

  let cSeq = 1001;
  let sSeq = 5001;

  specs.push({
    offsetSec: 0.014,
    bytes: buildTcpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 51422,
      dstPort: 80,
      seq: cSeq,
      ack: sSeq,
      flags: 0x18,
      payload: buildHttpBytes(httpGet),
    }),
  });
  cSeq += httpGet.length;

  specs.push({
    offsetSec: 0.0192,
    bytes: buildTcpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 80,
      dstPort: 51422,
      seq: sSeq,
      ack: cSeq,
      flags: 0x18,
      payload: buildHttpBytes(httpGetOk),
    }),
  });
  sSeq += httpGetOk.length;

  specs.push({
    offsetSec: 0.245,
    bytes: buildTcpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 51422,
      dstPort: 80,
      seq: cSeq,
      ack: sSeq,
      flags: 0x18,
      payload: buildHttpBytes(httpPost),
    }),
  });
  cSeq += httpPost.length;

  specs.push({
    offsetSec: 0.258,
    bytes: buildTcpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 80,
      dstPort: 51422,
      seq: sSeq,
      ack: cSeq,
      flags: 0x18,
      payload: buildHttpBytes(httpPostResp),
    }),
  });
  sSeq += httpPostResp.length;

  // FIN teardown
  specs.push({
    offsetSec: 0.262,
    bytes: buildTcpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 51422,
      dstPort: 80,
      seq: cSeq,
      ack: sSeq,
      flags: 0x11,
    }),
  });
  specs.push({
    offsetSec: 0.265,
    bytes: buildTcpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 80,
      dstPort: 51422,
      seq: sSeq,
      ack: cSeq + 1,
      flags: 0x11,
    }),
  });

  // Suspicious oversized DNS exfiltration query
  specs.push({
    offsetSec: 0.412,
    bytes: buildUdpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: dnsIp,
      srcPort: 58901,
      dstPort: 53,
      payload: buildDnsQueryPayload(
        0x9e01,
        '4d5a90000300000004000000ffff.exfil.shadow-relay.net',
        16
      ),
    }),
  });
  specs.push({
    offsetSec: 0.438,
    bytes: buildUdpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: dnsIp,
      dstIp: clientIp,
      srcPort: 53,
      dstPort: 58901,
      payload: buildDnsResponsePayload(
        0x9e01,
        '4d5a90000300000004000000ffff.exfil.shadow-relay.net',
        '198.51.100.77'
      ),
    }),
  });

  return serializePcap(BASE_TS, specs);
}

function buildCase02(): Uint8Array {
  const victimMac = 'aa:bb:cc:11:22:33';
  const gwMac = '00:1a:2b:3c:4d:01';
  const rogueMac = 'de:ad:be:ef:99:11';
  const victimIp = '192.168.1.50';
  const gwIp = '192.168.1.1';
  const targetIp = '8.8.8.8';

  const specs: PcapPacketSpec[] = [
    {
      offsetSec: 0.0,
      bytes: buildArpFrame({
        srcMac: victimMac,
        dstMac: 'ff:ff:ff:ff:ff:ff',
        opcode: 1,
        senderMac: victimMac,
        senderIp: victimIp,
        targetMac: '00:00:00:00:00:00',
        targetIp: gwIp,
      }),
    },
    {
      offsetSec: 0.0014,
      bytes: buildArpFrame({
        srcMac: gwMac,
        dstMac: victimMac,
        opcode: 2,
        senderMac: gwMac,
        senderIp: gwIp,
        targetMac: victimMac,
        targetIp: victimIp,
      }),
    },
    {
      offsetSec: 0.05,
      bytes: buildIcmpEcho({
        srcMac: victimMac,
        dstMac: gwMac,
        srcIp: victimIp,
        dstIp: targetIp,
        type: 8,
        id: 0x0401,
        seq: 1,
      }),
    },
    {
      offsetSec: 0.064,
      bytes: buildIcmpEcho({
        srcMac: gwMac,
        dstMac: victimMac,
        srcIp: targetIp,
        dstIp: victimIp,
        type: 0,
        id: 0x0401,
        seq: 1,
        ttl: 56,
      }),
    },
    // Rogue gratuitous ARP spoofing reply
    {
      offsetSec: 0.31,
      bytes: buildArpFrame({
        srcMac: rogueMac,
        dstMac: victimMac,
        opcode: 2,
        senderMac: rogueMac,
        senderIp: gwIp,
        targetMac: victimMac,
        targetIp: victimIp,
      }),
    },
    {
      offsetSec: 0.52,
      bytes: buildArpFrame({
        srcMac: rogueMac,
        dstMac: victimMac,
        opcode: 2,
        senderMac: rogueMac,
        senderIp: gwIp,
        targetMac: victimMac,
        targetIp: victimIp,
      }),
    },
    // Victim now sends ICMP and TCP toward rogue MAC!
    {
      offsetSec: 0.78,
      bytes: buildIcmpEcho({
        srcMac: victimMac,
        dstMac: rogueMac,
        srcIp: victimIp,
        dstIp: targetIp,
        type: 8,
        id: 0x0401,
        seq: 2,
      }),
    },
    {
      offsetSec: 0.802,
      bytes: buildIcmpEcho({
        srcMac: rogueMac,
        dstMac: victimMac,
        srcIp: targetIp,
        dstIp: victimIp,
        type: 0,
        id: 0x0401,
        seq: 2,
        ttl: 55,
      }),
    },
    {
      offsetSec: 1.05,
      bytes: buildTcpFrame({
        srcMac: victimMac,
        dstMac: rogueMac,
        srcIp: victimIp,
        dstIp: '93.184.216.34',
        srcPort: 49210,
        dstPort: 80,
        seq: 2000,
        ack: 0,
        flags: 0x02,
      }),
    },
    {
      offsetSec: 1.08,
      bytes: buildTcpFrame({
        srcMac: rogueMac,
        dstMac: victimMac,
        srcIp: '93.184.216.34',
        dstIp: victimIp,
        srcPort: 80,
        dstPort: 49210,
        seq: 9000,
        ack: 2001,
        flags: 0x12,
      }),
    },
  ];

  return serializePcap(BASE_TS + 120, specs);
}

function buildCase03(): Uint8Array {
  const scannerMac = '4c:5e:0c:11:a0:22';
  const targetMac = '00:50:56:8e:19:44';
  const scannerIp = '185.220.101.74';
  const targetIp = '203.0.113.50';

  const ports = [21, 22, 23, 80, 443, 3306, 8080, 8443];
  const openPorts = new Set([22, 443]);

  const specs: PcapPacketSpec[] = [];
  let t = 0;

  ports.forEach((port, idx) => {
    const srcPort = 41000 + idx;
    specs.push({
      offsetSec: t,
      bytes: buildTcpFrame({
        srcMac: scannerMac,
        dstMac: targetMac,
        srcIp: scannerIp,
        dstIp: targetIp,
        srcPort,
        dstPort: port,
        seq: 10000 + idx * 100,
        ack: 0,
        flags: 0x02,
        window: 1024,
      }),
    });

    if (openPorts.has(port)) {
      specs.push({
        offsetSec: t + 0.0021,
        bytes: buildTcpFrame({
          srcMac: targetMac,
          dstMac: scannerMac,
          srcIp: targetIp,
          dstIp: scannerIp,
          srcPort: port,
          dstPort: srcPort,
          seq: 70000 + idx * 500,
          ack: 10001 + idx * 100,
          flags: 0x12, // SYN, ACK
        }),
      });
      specs.push({
        offsetSec: t + 0.0026,
        bytes: buildTcpFrame({
          srcMac: scannerMac,
          dstMac: targetMac,
          srcIp: scannerIp,
          dstIp: targetIp,
          srcPort,
          dstPort: port,
          seq: 10001 + idx * 100,
          ack: 0,
          flags: 0x04, // Half-open RST
          window: 0,
        }),
      });
    } else {
      specs.push({
        offsetSec: t + 0.0018,
        bytes: buildTcpFrame({
          srcMac: targetMac,
          dstMac: scannerMac,
          srcIp: targetIp,
          dstIp: scannerIp,
          srcPort: port,
          dstPort: srcPort,
          seq: 0,
          ack: 10001 + idx * 100,
          flags: 0x14, // RST, ACK
          window: 0,
        }),
      });
    }
    t += 0.015;
  });

  return serializePcap(BASE_TS + 300, specs);
}

function buildCase04(): Uint8Array {
  const clientMac = '8c:85:90:22:14:9a';
  const gwMac = '00:0c:29:a1:77:01';
  const clientIp = '172.16.40.18';
  const dnsIp = '172.16.40.2';
  const srvIp = '198.51.100.88';

  const ch = buildTlsClientHello('api.telemetry-vault.io');
  const sh = buildTlsServerHello();
  const app1 = buildTlsAppData(96);
  const app2 = buildTlsAppData(144);

  let cSeq = 3000;
  let sSeq = 8000;

  const specs: PcapPacketSpec[] = [
    {
      offsetSec: 0,
      bytes: buildUdpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: dnsIp,
        srcPort: 60114,
        dstPort: 53,
        payload: buildDnsQueryPayload(0x22cc, 'api.telemetry-vault.io'),
      }),
    },
    {
      offsetSec: 0.006,
      bytes: buildUdpFrame({
        srcMac: gwMac,
        dstMac: clientMac,
        srcIp: dnsIp,
        dstIp: clientIp,
        srcPort: 53,
        dstPort: 60114,
        payload: buildDnsResponsePayload(0x22cc, 'api.telemetry-vault.io', srvIp),
      }),
    },
    {
      offsetSec: 0.011,
      bytes: buildTcpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 55108,
        dstPort: 443,
        seq: cSeq,
        ack: 0,
        flags: 0x02,
      }),
    },
    {
      offsetSec: 0.029,
      bytes: buildTcpFrame({
        srcMac: gwMac,
        dstMac: clientMac,
        srcIp: srvIp,
        dstIp: clientIp,
        srcPort: 443,
        dstPort: 55108,
        seq: sSeq,
        ack: cSeq + 1,
        flags: 0x12,
      }),
    },
    {
      offsetSec: 0.0295,
      bytes: buildTcpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 55108,
        dstPort: 443,
        seq: ++cSeq,
        ack: ++sSeq,
        flags: 0x10,
      }),
    },
    {
      offsetSec: 0.031,
      bytes: buildTcpFrame({
        srcMac: clientMac,
        dstMac: gwMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 55108,
        dstPort: 443,
        seq: cSeq,
        ack: sSeq,
        flags: 0x18,
        payload: ch,
      }),
    },
  ];
  cSeq += ch.length;

  specs.push({
    offsetSec: 0.052,
    bytes: buildTcpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 443,
      dstPort: 55108,
      seq: sSeq,
      ack: cSeq,
      flags: 0x18,
      payload: sh,
    }),
  });
  sSeq += sh.length;

  specs.push({
    offsetSec: 0.056,
    bytes: buildTcpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 55108,
      dstPort: 443,
      seq: cSeq,
      ack: sSeq,
      flags: 0x18,
      payload: app1,
    }),
  });
  cSeq += app1.length;

  specs.push({
    offsetSec: 0.079,
    bytes: buildTcpFrame({
      srcMac: gwMac,
      dstMac: clientMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 443,
      dstPort: 55108,
      seq: sSeq,
      ack: cSeq,
      flags: 0x18,
      payload: app2,
    }),
  });
  sSeq += app2.length;

  specs.push({
    offsetSec: 0.09,
    bytes: buildTcpFrame({
      srcMac: clientMac,
      dstMac: gwMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 55108,
      dstPort: 443,
      seq: cSeq,
      ack: sSeq,
      flags: 0x11,
    }),
  });

  return serializePcap(BASE_TS + 600, specs);
}

function buildCase05(): Uint8Array {
  const srcMac = '00:25:90:aa:12:01';
  const dstMac = '00:25:90:bb:34:02';
  const clientIp = '10.0.5.12';
  const srvIp = '10.0.5.90';

  const chunk1 = buildHttpBytes('POST /ingest/batch HTTP/1.1\r\nHost: metrics.local\r\nContent-Length: 160\r\n\r\n');
  const chunk2 = buildHttpBytes('{"batch":1,"samples":[12,18,22,25,31,34,39,42]}');
  const chunk3 = buildHttpBytes('{"batch":2,"samples":[44,48,51,55,59,62,67,71]}');

  let cSeq = 10000;
  let sSeq = 20000;

  const specs: PcapPacketSpec[] = [
    {
      offsetSec: 0,
      bytes: buildTcpFrame({
        srcMac,
        dstMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 48200,
        dstPort: 8080,
        seq: cSeq,
        ack: 0,
        flags: 0x02,
      }),
    },
    {
      offsetSec: 0.001,
      bytes: buildTcpFrame({
        srcMac: dstMac,
        dstMac: srcMac,
        srcIp: srvIp,
        dstIp: clientIp,
        srcPort: 8080,
        dstPort: 48200,
        seq: sSeq,
        ack: cSeq + 1,
        flags: 0x12,
      }),
    },
    {
      offsetSec: 0.0012,
      bytes: buildTcpFrame({
        srcMac,
        dstMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 48200,
        dstPort: 8080,
        seq: ++cSeq,
        ack: ++sSeq,
        flags: 0x10,
      }),
    },
    {
      offsetSec: 0.004,
      bytes: buildTcpFrame({
        srcMac,
        dstMac,
        srcIp: clientIp,
        dstIp: srvIp,
        srcPort: 48200,
        dstPort: 8080,
        seq: cSeq,
        ack: sSeq,
        flags: 0x18,
        payload: chunk1,
      }),
    },
    {
      offsetSec: 0.006,
      bytes: buildTcpFrame({
        srcMac: dstMac,
        dstMac: srcMac,
        srcIp: srvIp,
        dstIp: clientIp,
        srcPort: 8080,
        dstPort: 48200,
        seq: sSeq,
        ack: cSeq + chunk1.length,
        flags: 0x10,
      }),
    },
  ];
  cSeq += chunk1.length;

  const lostSeq = cSeq;
  // Original segment
  specs.push({
    offsetSec: 0.01,
    bytes: buildTcpFrame({
      srcMac,
      dstMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 48200,
      dstPort: 8080,
      seq: lostSeq,
      ack: sSeq,
      flags: 0x18,
      payload: chunk2,
    }),
  });
  cSeq += chunk2.length;

  // Next segment arrives out-of-order, triggering Duplicate ACKs
  specs.push({
    offsetSec: 0.012,
    bytes: buildTcpFrame({
      srcMac,
      dstMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 48200,
      dstPort: 8080,
      seq: cSeq,
      ack: sSeq,
      flags: 0x18,
      payload: chunk3,
    }),
  });

  // 2 Duplicate ACKs for lostSeq
  specs.push({
    offsetSec: 0.014,
    bytes: buildTcpFrame({
      srcMac: dstMac,
      dstMac: srcMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 8080,
      dstPort: 48200,
      seq: sSeq,
      ack: lostSeq,
      flags: 0x10,
    }),
  });
  specs.push({
    offsetSec: 0.015,
    bytes: buildTcpFrame({
      srcMac: dstMac,
      dstMac: srcMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 8080,
      dstPort: 48200,
      seq: sSeq,
      ack: lostSeq,
      flags: 0x10,
    }),
  });

  // Retransmission of lostSeq
  specs.push({
    offsetSec: 0.045,
    bytes: buildTcpFrame({
      srcMac,
      dstMac,
      srcIp: clientIp,
      dstIp: srvIp,
      srcPort: 48200,
      dstPort: 8080,
      seq: lostSeq,
      ack: sSeq,
      flags: 0x18,
      payload: chunk2,
    }),
  });

  // ZeroWindow advertisement from overloaded receiver
  specs.push({
    offsetSec: 0.048,
    bytes: buildTcpFrame({
      srcMac: dstMac,
      dstMac: srcMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 8080,
      dstPort: 48200,
      seq: sSeq,
      ack: cSeq + chunk3.length,
      flags: 0x10,
      window: 0,
    }),
  });

  // Window update recovery
  specs.push({
    offsetSec: 0.255,
    bytes: buildTcpFrame({
      srcMac: dstMac,
      dstMac: srcMac,
      srcIp: srvIp,
      dstIp: clientIp,
      srcPort: 8080,
      dstPort: 48200,
      seq: sSeq,
      ack: cSeq + chunk3.length,
      flags: 0x10,
      window: 32768,
    }),
  });

  return serializePcap(BASE_TS + 900, specs);
}

export const SAMPLE_SCENARIOS: CaptureScenario[] = [
  {
    id: 'case-http-exfil',
    title: 'Cleartext Auth & DNS Exfiltration',
    subtitle: 'HTTP login capture + suspicious DNS tunnel',
    category: 'Security Forensics',
    difficulty: 'Foundational',
    description:
      'Investigate a workstation login sequence over unencrypted HTTP followed by an anomalous high-entropy DNS query targeting an external relay domain.',
    fileName: 'case01_http_exfil.pcap',
    pcapBytes: buildCase01(),
    tasks: [
      {
        id: 't1-ip',
        question: 'What IP address did portal.corp-internal.local resolve to?',
        hintFilter: 'dns.flags.response == 1',
        hintText: 'Filter for DNS responses and inspect the Answer record.',
        expectedAnswers: ['10.20.4.15'],
        placeholder: 'e.g. 10.0.0.1',
      },
      {
        id: 't1-pass',
        question: 'What cleartext password was submitted in the HTTP POST request?',
        hintFilter: 'http.request.method == "POST"',
        hintText: 'Filter for HTTP POST requests or use Follow TCP Stream on frame 8.',
        expectedAnswers: ['Winter2026!Vault'],
        placeholder: 'Exact password string',
      },
      {
        id: 't1-dns',
        question: 'Which domain suffix received the oversized DNS exfiltration query?',
        hintFilter: 'dns && frame.len > 100',
        hintText: 'Inspect the last two DNS packets in the capture.',
        expectedAnswers: ['shadow-relay.net', 'exfil.shadow-relay.net'],
        placeholder: 'e.g. example.net',
      },
    ],
  },
  {
    id: 'case-arp-spoof',
    title: 'ARP Cache Poisoning & MITM',
    subtitle: 'Duplicate gateway MAC & redirected traffic',
    category: 'Security Forensics',
    difficulty: 'Intermediate',
    description:
      'Analyze an internal LAN segment where a rogue host injects spoofed ARP replies claiming to own the default gateway IP address.',
    fileName: 'case02_arp_mitm.pcap',
    pcapBytes: buildCase02(),
    tasks: [
      {
        id: 't2-legit',
        question: 'What is the legitimate MAC address of gateway 192.168.1.1?',
        hintFilter: 'arp.opcode == 2',
        hintText: 'Compare the first ARP reply (frame 2) with later replies.',
        expectedAnswers: ['00:1a:2b:3c:4d:01'],
        placeholder: 'xx:xx:xx:xx:xx:xx',
      },
      {
        id: 't2-rogue',
        question: 'What rogue MAC address impersonated the gateway?',
        hintFilter: 'arp.opcode == 2',
        hintText: 'Check the Expert Alert on frame 5 or inspect Ethernet II source MACs.',
        expectedAnswers: ['de:ad:be:ef:99:11'],
        placeholder: 'xx:xx:xx:xx:xx:xx',
      },
    ],
  },
  {
    id: 'case-syn-scan',
    title: 'TCP SYN Port Scan Probe',
    subtitle: 'Half-open reconnaissance across 8 ports',
    category: 'Security Forensics',
    difficulty: 'Foundational',
    description:
      'Examine rapid sequential SYN probes from an external IP to identify which services responded open (SYN, ACK) versus closed (RST, ACK).',
    fileName: 'case03_syn_scan.pcap',
    pcapBytes: buildCase03(),
    tasks: [
      {
        id: 't3-scanner',
        question: 'Which source IP conducted the SYN scan?',
        hintFilter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
        hintText: 'Filter for outgoing SYN packets without ACK.',
        expectedAnswers: ['185.220.101.74'],
        placeholder: 'Scanner IPv4 address',
      },
      {
        id: 't3-open',
        question: 'List one open TCP destination port that replied with SYN, ACK.',
        hintFilter: 'tcp.flags.syn == 1 && tcp.flags.ack == 1',
        hintText: 'Filter for SYN+ACK responses and check the Source Port.',
        expectedAnswers: ['22', '443'],
        placeholder: 'Port number',
      },
    ],
  },
  {
    id: 'case-tls-handshake',
    title: 'TLS 1.3 Handshake & SNI Inspection',
    subtitle: 'DNS lookup, ClientHello SNI & encrypted flow',
    category: 'Protocol Analysis',
    difficulty: 'Foundational',
    description:
      'Trace an encrypted HTTPS session from DNS resolution through TCP handshake and TLS ClientHello Server Name Indication (SNI) metadata.',
    fileName: 'case04_tls_handshake.pcap',
    pcapBytes: buildCase04(),
    tasks: [
      {
        id: 't4-sni',
        question: 'What hostname was advertised in the TLS ClientHello SNI extension?',
        hintFilter: 'tls.handshake.type == 1',
        hintText: 'Expand the Transport Layer Security layer on frame 6.',
        expectedAnswers: ['api.telemetry-vault.io'],
        placeholder: 'SNI hostname',
      },
    ],
  },
  {
    id: 'case-tcp-retrans',
    title: 'TCP Retransmission & ZeroWindow',
    subtitle: 'Duplicate ACKs, packet recovery & receiver stall',
    category: 'Performance Diagnostics',
    difficulty: 'Advanced',
    description:
      'Diagnose throughput degradation caused by a dropped segment, consecutive Duplicate ACKs, Fast Retransmission, and a TCP ZeroWindow flow-control stall.',
    fileName: 'case05_tcp_retransmission.pcap',
    pcapBytes: buildCase05(),
    tasks: [
      {
        id: 't5-frame',
        question: 'Which frame number contains the TCP ZeroWindow advertisement?',
        hintFilter: 'tcp.window_size == 0',
        hintText: 'Filter for tcp.window_size == 0 or tcp.analysis.flags.',
        expectedAnswers: ['11'],
        placeholder: 'Frame number',
      },
    ],
  },
];
