/**
 * Safe Display Filter expression parser, validator, and evaluator.
 * Uses a hand-written recursive-descent tokenizer + AST evaluator.
 * ZERO eval() / Function() / arbitrary code execution.
 */
import type { FilterValidationResult, PacketSummary } from '../shared/types.ts';

type TokenType =
  | 'IDENT'
  | 'NUMBER'
  | 'STRING'
  | 'OP'
  | 'AND'
  | 'OR'
  | 'NOT'
  | 'LPAREN'
  | 'RPAREN'
  | 'EOF';

interface Token {
  type: TokenType;
  value: string;
  pos: number;
}

type AstNode =
  | { kind: 'protocol'; name: string }
  | { kind: 'compare'; field: string; op: string; value: string | number }
  | { kind: 'and'; left: AstNode; right: AstNode }
  | { kind: 'or'; left: AstNode; right: AstNode }
  | { kind: 'not'; expr: AstNode };

const KNOWN_PROTOCOLS = new Set([
  'tcp',
  'udp',
  'http',
  'https',
  'tls',
  'ssl',
  'dns',
  'icmp',
  'arp',
  'ipv4',
  'ipv6',
  'ip',
  'unknown',
]);

export const SUPPORTED_FILTER_FIELDS = [
  'ip.src',
  'ip.dst',
  'ip.addr',
  'ip.ttl',
  'ip.proto',
  'ip.version',
  'tcp.port',
  'tcp.srcport',
  'tcp.dstport',
  'tcp.seq',
  'tcp.ack',
  'tcp.window',
  'tcp.flags.syn',
  'tcp.flags.ack',
  'tcp.flags.fin',
  'tcp.flags.rst',
  'tcp.flags.psh',
  'tcp.flags.urg',
  'udp.port',
  'udp.srcport',
  'udp.dstport',
  'frame.len',
  'frame.number',
  'http.request.method',
  'http.request.uri',
  'http.host',
  'http.response.code',
  'http.content_type',
  'tls.handshake.type',
  'tls.sni',
  'dns.qry.name',
  'dns.qry.type',
  'icmp.type',
  'icmp.code',
  'eth.src',
  'eth.dst',
  'info',
];

const KNOWN_FIELDS = new Set(SUPPORTED_FILTER_FIELDS);

function tokenize(input: string): { tokens: Token[]; error?: string; pos?: number } {
  const tokens: Token[] = [];
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(', pos: i++ });
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')', pos: i++ });
      continue;
    }

    // Two-character operators
    const two = input.slice(i, i + 2);
    if (two === '&&') {
      tokens.push({ type: 'AND', value: '&&', pos: i });
      i += 2;
      continue;
    }
    if (two === '||') {
      tokens.push({ type: 'OR', value: '||', pos: i });
      i += 2;
      continue;
    }
    if (two === '==' || two === '!=' || two === '>=' || two === '<=') {
      tokens.push({ type: 'OP', value: two, pos: i });
      i += 2;
      continue;
    }

    if (ch === '!' ) {
      tokens.push({ type: 'NOT', value: '!', pos: i++ });
      continue;
    }
    if (ch === '>' || ch === '<') {
      tokens.push({ type: 'OP', value: ch, pos: i++ });
      continue;
    }
    if (ch === '=') {
      return { tokens, error: `Unexpected '=' at position ${i}. Did you mean '=='?`, pos: i };
    }

    // Quoted string
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i++;
      let str = '';
      while (i < input.length && input[i] !== quote) {
        if (input[i] === '\\' && i + 1 < input.length) {
          i++;
        }
        str += input[i++];
      }
      if (i >= input.length) {
        return { tokens, error: `Unterminated string literal at position ${start}.`, pos: start };
      }
      i++; // skip closing quote
      tokens.push({ type: 'STRING', value: str, pos: start });
      continue;
    }

    // Identifier / IP address / URI / number token
    if (/[A-Za-z0-9_.:/\-]/.test(ch)) {
      const start = i;
      let val = '';
      while (i < input.length && /[A-Za-z0-9_.:/\-]/.test(input[i])) {
        val += input[i++];
      }
      const lower = val.toLowerCase();
      if (lower === 'and') {
        tokens.push({ type: 'AND', value: 'and', pos: start });
      } else if (lower === 'or') {
        tokens.push({ type: 'OR', value: 'or', pos: start });
      } else if (lower === 'not') {
        tokens.push({ type: 'NOT', value: 'not', pos: start });
      } else if (lower === 'contains') {
        tokens.push({ type: 'OP', value: 'contains', pos: start });
      } else if (/^\d+(\.\d+)?$/.test(val) && !val.includes('..') && (val.match(/\./g) || []).length <= 1) {
        tokens.push({ type: 'NUMBER', value: val, pos: start });
      } else {
        tokens.push({ type: 'IDENT', value: val, pos: start });
      }
      continue;
    }

    return { tokens, error: `Unexpected character '${ch}' at position ${i}.`, pos: i };
  }

  tokens.push({ type: 'EOF', value: '', pos: input.length });
  return { tokens };
}

class FilterParseError extends Error {
  position: number;
  constructor(message: string, position: number) {
    super(message);
    this.position = position;
  }
}

export function compileDisplayFilter(expression: string): {
  validation: FilterValidationResult;
  predicate: (pkt: PacketSummary) => boolean;
} {
  const trimmed = (expression || '').trim();
  if (!trimmed) {
    return {
      validation: { valid: true, fieldsUsed: [], normalized: '' },
      predicate: () => true,
    };
  }
  if (trimmed.length > 500) {
    return {
      validation: {
        valid: false,
        error: 'Filter expression exceeds maximum length of 500 characters.',
        position: 500,
        fieldsUsed: [],
        normalized: trimmed,
      },
      predicate: () => false,
    };
  }

  const lex = tokenize(trimmed);
  if (lex.error) {
    return {
      validation: {
        valid: false,
        error: lex.error,
        position: lex.pos,
        fieldsUsed: [],
        normalized: trimmed,
      },
      predicate: () => false,
    };
  }

  const tokens = lex.tokens;
  let pos = 0;
  const fieldsUsed = new Set<string>();

  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  function parseOr(): AstNode {
    let left = parseAnd();
    while (peek().type === 'OR') {
      consume();
      const right = parseAnd();
      left = { kind: 'or', left, right };
    }
    return left;
  }

  function parseAnd(): AstNode {
    let left = parseNot();
    while (peek().type === 'AND') {
      consume();
      const right = parseNot();
      left = { kind: 'and', left, right };
    }
    return left;
  }

  function parseNot(): AstNode {
    if (peek().type === 'NOT') {
      consume();
      return { kind: 'not', expr: parseNot() };
    }
    return parsePrimary();
  }

  function parsePrimary(): AstNode {
    const tok = peek();
    if (tok.type === 'LPAREN') {
      consume();
      const expr = parseOr();
      if (peek().type !== 'RPAREN') {
        throw new FilterParseError(`Missing closing parenthesis ')' at position ${peek().pos}.`, peek().pos);
      }
      consume();
      return expr;
    }

    if (tok.type === 'IDENT') {
      consume();
      const lower = tok.value.toLowerCase();

      // Check if followed by comparison operator
      if (peek().type === 'OP') {
        const opTok = consume();
        if (!KNOWN_FIELDS.has(lower)) {
          throw new FilterParseError(
            `Unknown filter field '${tok.value}' at position ${tok.pos}.`,
            tok.pos
          );
        }
        fieldsUsed.add(lower);
        const valTok = consume();
        if (valTok.type === 'NUMBER') {
          return { kind: 'compare', field: lower, op: opTok.value, value: Number(valTok.value) };
        }
        if (valTok.type === 'IDENT' || valTok.type === 'STRING') {
          return { kind: 'compare', field: lower, op: opTok.value, value: valTok.value };
        }
        throw new FilterParseError(
          `Expected a value after '${opTok.value}' at position ${valTok.pos}.`,
          valTok.pos
        );
      }

      // Bare protocol keyword
      if (KNOWN_PROTOCOLS.has(lower)) {
        fieldsUsed.add(lower);
        return { kind: 'protocol', name: lower };
      }

      // Bare boolean flag field like tcp.flags.syn
      if (lower.startsWith('tcp.flags.') && KNOWN_FIELDS.has(lower)) {
        fieldsUsed.add(lower);
        return { kind: 'compare', field: lower, op: '==', value: 1 };
      }

      throw new FilterParseError(
        KNOWN_FIELDS.has(lower)
          ? `Field '${tok.value}' requires an operator (e.g. '${tok.value} == ...') at position ${tok.pos}.`
          : `Unknown protocol or field '${tok.value}' at position ${tok.pos}.`,
        tok.pos
      );
    }

    throw new FilterParseError(
      tok.type === 'EOF'
        ? `Unexpected end of filter expression at position ${tok.pos}.`
        : `Unexpected token '${tok.value}' at position ${tok.pos}.`,
      tok.pos
    );
  }

  try {
    const ast = parseOr();
    if (peek().type !== 'EOF') {
      throw new FilterParseError(
        `Unexpected token '${peek().value}' at position ${peek().pos}. Did you forget '&&' or '||'?`,
        peek().pos
      );
    }

    const evalNode = (node: AstNode, pkt: PacketSummary): boolean => {
      switch (node.kind) {
        case 'and':
          return evalNode(node.left, pkt) && evalNode(node.right, pkt);
        case 'or':
          return evalNode(node.left, pkt) || evalNode(node.right, pkt);
        case 'not':
          return !evalNode(node.expr, pkt);
        case 'protocol':
          return matchProtocol(pkt, node.name);
        case 'compare':
          return matchComparison(pkt, node.field, node.op, node.value);
      }
    };

    return {
      validation: {
        valid: true,
        fieldsUsed: Array.from(fieldsUsed),
        normalized: trimmed,
      },
      predicate: (pkt: PacketSummary) => evalNode(ast, pkt),
    };
  } catch (err) {
    const parseErr = err as FilterParseError;
    return {
      validation: {
        valid: false,
        error: parseErr.message || 'Invalid display filter syntax.',
        position: parseErr.position ?? 0,
        fieldsUsed: Array.from(fieldsUsed),
        normalized: trimmed,
      },
      predicate: () => false,
    };
  }
}

function matchProtocol(pkt: PacketSummary, proto: string): boolean {
  switch (proto) {
    case 'tcp':
      return pkt.transportProtocol === 'TCP' || pkt.layers.includes('TCP');
    case 'udp':
      return pkt.transportProtocol === 'UDP' || pkt.layers.includes('UDP');
    case 'http':
      return pkt.protocol === 'HTTP' || pkt.layers.includes('HTTP');
    case 'https':
    case 'tls':
    case 'ssl':
      return (
        pkt.protocol === 'TLS' ||
        pkt.layers.includes('TLS') ||
        (pkt.transportProtocol === 'TCP' && (pkt.srcPort === 443 || pkt.dstPort === 443))
      );
    case 'dns':
      return pkt.protocol === 'DNS' || pkt.layers.includes('DNS');
    case 'icmp':
      return pkt.protocol === 'ICMP' || pkt.layers.includes('ICMP');
    case 'arp':
      return pkt.protocol === 'ARP' || pkt.layers.includes('ARP');
    case 'ipv4':
      return pkt.ipVersion === 4;
    case 'ipv6':
      return pkt.ipVersion === 6;
    case 'ip':
      return pkt.ipVersion === 4 || pkt.ipVersion === 6;
    case 'unknown':
      return pkt.protocol === 'Unknown';
    default:
      return false;
  }
}

function matchComparison(
  pkt: PacketSummary,
  field: string,
  op: string,
  rawTarget: string | number
): boolean {
  // Multi-valued fields (either src OR dst)
  if (field === 'ip.addr') {
    const t = String(rawTarget);
    if (op === '==') return pkt.srcIp === t || pkt.dstIp === t;
    if (op === '!=') return pkt.srcIp !== t && pkt.dstIp !== t;
    if (op === 'contains') return pkt.srcIp.includes(t) || pkt.dstIp.includes(t);
    return false;
  }
  if (field === 'tcp.port') {
    if (pkt.transportProtocol !== 'TCP') return false;
    return compareMultiPort(pkt.srcPort, pkt.dstPort, op, Number(rawTarget));
  }
  if (field === 'udp.port') {
    if (pkt.transportProtocol !== 'UDP') return false;
    return compareMultiPort(pkt.srcPort, pkt.dstPort, op, Number(rawTarget));
  }

  let actual: string | number | null = null;

  switch (field) {
    case 'ip.src': actual = pkt.srcIp; break;
    case 'ip.dst': actual = pkt.dstIp; break;
    case 'ip.ttl': actual = pkt.ttl; break;
    case 'ip.proto': actual = pkt.ipProto; break;
    case 'ip.version': actual = pkt.ipVersion; break;
    case 'tcp.srcport': actual = pkt.transportProtocol === 'TCP' ? pkt.srcPort : null; break;
    case 'tcp.dstport': actual = pkt.transportProtocol === 'TCP' ? pkt.dstPort : null; break;
    case 'tcp.seq': actual = pkt.tcpSeq; break;
    case 'tcp.ack': actual = pkt.tcpAck; break;
    case 'tcp.window': actual = pkt.tcpWindow; break;
    case 'tcp.flags.syn': actual = pkt.tcpFlags ? (pkt.tcpFlags.syn ? 1 : 0) : null; break;
    case 'tcp.flags.ack': actual = pkt.tcpFlags ? (pkt.tcpFlags.ack ? 1 : 0) : null; break;
    case 'tcp.flags.fin': actual = pkt.tcpFlags ? (pkt.tcpFlags.fin ? 1 : 0) : null; break;
    case 'tcp.flags.rst': actual = pkt.tcpFlags ? (pkt.tcpFlags.rst ? 1 : 0) : null; break;
    case 'tcp.flags.psh': actual = pkt.tcpFlags ? (pkt.tcpFlags.psh ? 1 : 0) : null; break;
    case 'tcp.flags.urg': actual = pkt.tcpFlags ? (pkt.tcpFlags.urg ? 1 : 0) : null; break;
    case 'udp.srcport': actual = pkt.transportProtocol === 'UDP' ? pkt.srcPort : null; break;
    case 'udp.dstport': actual = pkt.transportProtocol === 'UDP' ? pkt.dstPort : null; break;
    case 'frame.len': actual = pkt.length; break;
    case 'frame.number': actual = pkt.no; break;
    case 'http.request.method': actual = pkt.httpMethod; break;
    case 'http.request.uri': actual = pkt.httpUri; break;
    case 'http.host': actual = pkt.httpHost; break;
    case 'http.response.code': actual = pkt.httpStatus; break;
    case 'http.content_type': actual = pkt.httpContentType; break;
    case 'tls.handshake.type': actual = pkt.tlsHandshakeType; break;
    case 'tls.sni': actual = pkt.tlsSni; break;
    case 'dns.qry.name': actual = pkt.dnsQueryName; break;
    case 'dns.qry.type': actual = pkt.dnsQueryType; break;
    case 'icmp.type': actual = pkt.icmpType; break;
    case 'icmp.code': actual = pkt.icmpCode; break;
    case 'eth.src': actual = pkt.srcMac; break;
    case 'eth.dst': actual = pkt.dstMac; break;
    case 'info': actual = pkt.info; break;
  }

  if (actual === null || actual === undefined) return false;

  if (op === 'contains') {
    return String(actual).toLowerCase().includes(String(rawTarget).toLowerCase());
  }

  if (typeof actual === 'number') {
    const numTarget = Number(rawTarget);
    if (Number.isNaN(numTarget)) return false;
    if (op === '==') return actual === numTarget;
    if (op === '!=') return actual !== numTarget;
    if (op === '>') return actual > numTarget;
    if (op === '<') return actual < numTarget;
    if (op === '>=') return actual >= numTarget;
    if (op === '<=') return actual <= numTarget;
    return false;
  }

  const strActual = actual.toLowerCase();
  const strTarget = String(rawTarget).toLowerCase();
  if (op === '==') return strActual === strTarget;
  if (op === '!=') return strActual !== strTarget;
  return false;
}

function compareMultiPort(
  srcPort: number | null,
  dstPort: number | null,
  op: string,
  target: number
): boolean {
  if (Number.isNaN(target)) return false;
  if (op === '==') return srcPort === target || dstPort === target;
  if (op === '!=') return srcPort !== target && dstPort !== target;
  if (op === '>') return (srcPort !== null && srcPort > target) || (dstPort !== null && dstPort > target);
  if (op === '<') return (srcPort !== null && srcPort < target) || (dstPort !== null && dstPort < target);
  if (op === '>=') return (srcPort !== null && srcPort >= target) || (dstPort !== null && dstPort >= target);
  if (op === '<=') return (srcPort !== null && srcPort <= target) || (dstPort !== null && dstPort <= target);
  return false;
}

/**
 * Safe BPF capture-filter subset validator and pre-capture matcher.
 * Supports: tcp, udp, icmp, arp, port N, src port N, dst port N, host IP,
 * src host IP, dst host IP, and, or, not.
 */
export function compileBpfCaptureFilter(bpf: string): {
  valid: boolean;
  error?: string;
  predicate: (pkt: PacketSummary) => boolean;
} {
  const trimmed = (bpf || '').trim();
  if (!trimmed) return { valid: true, predicate: () => true };

  // Strict allowlist regex for BPF syntax safety
  if (!/^[a-zA-Z0-9\s.:()\-]+$/.test(trimmed)) {
    return {
      valid: false,
      error: 'Capture filter contains unsupported characters.',
      predicate: () => false,
    };
  }

  // Convert simple BPF clauses into our safe display filter AST
  const translated = trimmed
    .replace(/\band\b/gi, '&&')
    .replace(/\bor\b/gi, '||')
    .replace(/\bnot\b/gi, '!')
    .replace(/\bsrc\s+host\s+([0-9a-fA-F.:]+)/gi, 'ip.src == $1')
    .replace(/\bdst\s+host\s+([0-9a-fA-F.:]+)/gi, 'ip.dst == $1')
    .replace(/\bhost\s+([0-9a-fA-F.:]+)/gi, 'ip.addr == $1')
    .replace(/\bsrc\s+port\s+(\d+)/gi, '(tcp.srcport == $1 || udp.srcport == $1)')
    .replace(/\bdst\s+port\s+(\d+)/gi, '(tcp.dstport == $1 || udp.dstport == $1)')
    .replace(/(?<!src\s|dst\s)\bport\s+(\d+)/gi, '(tcp.port == $1 || udp.port == $1)');

  const compiled = compileDisplayFilter(translated);
  return {
    valid: compiled.validation.valid,
    error: compiled.validation.error,
    predicate: compiled.predicate,
  };
}
