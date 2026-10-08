// https://g.co/gemini/share/30de639853e3
// This is very rough, not usable yet, but looks super promising and effective. Initial analysis does take 30 seconds or so,
// but seems plausibly that we could batch download flutter versions, run this script on them, and get a working set of signatures
// for a wide range of Flutter versions very quickly. With a little extra logic we could even get a minimal set...

import { R2Pipe } from 'r2pipe-promise';
import type { Arch } from './loading.ts';

export type { R2Pipe };

export async function getSymbols(r2: R2Pipe, symbolNames: string[]) {
  const allSymbols = await r2.cmdj('isj'); // Get all symbols as JSON
  const symbolMap = {};

  let failed = false;
  for (const name of symbolNames) {
    const exactSymbol = allSymbols.find(s =>
      s.name === name ||
      s.realname === name ||
      s.demname === name
    );

    if (exactSymbol) {
      symbolMap[name] = exactSymbol;
    } else {
      const closeSymbols = allSymbols.filter(s =>
        s.name?.includes(name) ||
        s.realname?.includes(name) ||
        s.demname?.includes(name)
      );

      if (closeSymbols.length === 1) {
        symbolMap[name] = closeSymbols[0];
      } else if (closeSymbols.length > 1) {
        failed = true;
        console.warn(`Symbol ${name} not found exactly, but found similar symbols:`, closeSymbols);
      } else {
        failed = true;
        console.warn(`Symbol ${name} (or similar) not found in the binary.`);
      }
    }
  }

  if (failed) {
    console.log('Did successfully find:', Object.keys(symbolMap));
    throw new Error('Failed to find all symbols');
  }

  return symbolMap;
}

const PREFERRED_FINGERPRINT_BYTES = {
  "x86": 40,
  "x64": 30,
  "arm": 36,
  "arm64": 36
};

/**
 * Builds symbol entries from addresses sourced elsewhere - used for Apple platforms, where
 * the shipped binary is stripped and the addresses come from its dSYM. Radare2 still works
 * out each function's extent from the code itself.
 */
export async function getSymbolsFromAddresses(
  r2: R2Pipe,
  addresses: { [name: string]: number },
  wanted: Array<{ name: string, symbolName: string }>
) {
  const symbols: { [name: string]: { name: string, vaddr: number, size: number } } = {};

  for (const { name, symbolName } of wanted) {
    const vaddr = addresses[symbolName];
    if (vaddr === undefined) continue;

    await r2.cmd(`af @ ${vaddr}`);
    const functionInfo = (await r2.cmdj(`afij @ ${vaddr}`))?.[0];
    symbols[name] = { name, vaddr, size: functionInfo?.size ?? 0 };
  }

  const missing = wanted.filter(({ name }) => !symbols[name]).map(({ symbolName }) => symbolName);
  if (missing.length) throw new Error(`Missing symbols in provided addresses: ${missing}`);

  return symbols;
}

export async function generateSignatureForAddress(r2, symbol, arch: Arch, fingerprintBytes?: number) {
  const address = symbol.vaddr;
  await r2.cmd(`af @ ${address}`); // Analyze the function first (sometimes required to parse it correctly)

  // In some cases (iOS) the initial symbol lookup doesn't find the size - this ensures we
  // recheck it after the above function analysis:
  if (symbol.size === 0) {
    const functionInfo = await r2.cmdj(`afij @ ${address}`)[0];
    symbol.size = functionInfo?.size;
    if (!symbol.size) {
      throw new Error(`Could not determine size for symbol ${symbol.name} at address ${address}.`);
    }
  }

  const bytesToFingerprint = Math.min(
    fingerprintBytes ?? PREFERRED_FINGERPRINT_BYTES[arch],
    symbol.size
  );

  let instructions = await r2.cmdj(`pDj ${bytesToFingerprint} @ ${address}`);

  // Instructions have variable lengths, we might get a broken partial one, which breaks
  // parsing (and can even break it on the _previous_ instruction) so we drop all
  // invalid & following instructions. Radare2 labels these 'invalid' or 'ill' depending
  // on the version, and in some cases reports a truncated instruction as valid, so we
  // also drop anything whose bytes don't cover its full stated length:
  const invalidIndex = instructions.findIndex(instr =>
    instr.type === 'invalid' ||
    instr.type === 'ill' ||
    instr.bytes.length / 2 !== instr.size
  );
  if (invalidIndex !== -1) {
    console.log(`Dropping ${instructions.length - invalidIndex} invalid/partial instructions`);
    instructions = instructions.slice(0, invalidIndex);
  }

  if (!instructions || instructions.length === 0) {
    throw new Error(`Could not disassemble ${symbol.name} at ${address}.`);
  }

  return formatPattern(instructions.map(instr => maskInstruction(instr, arch)).join(''));
}

/**
 * Masks the volatile operands of a single instruction, returning a hex pattern where
 * unstable nibbles are replaced with '?'.
 */
function maskInstruction(instr, arch: Arch) {
    // For some instructions (differs per architecture) we mask certain arguments to make sure
    // we're flexible about very common & highly variable arguments. It's OK to have a few
    // variations, but we don't want a variation for every single build, or it'd be likely that
    // new builds would never match.
    let instrPattern = instr.bytes;

    if (instr.fcn_addr === 0) {
      // Across all architectures, if Radare2 doesn't think this is part of the function
      // (e.g. data) then we mask it completely.
      instrPattern = '?'.repeat(instr.bytes.length);
    } else if (arch === 'x86') {
      if (
        instr.bytes.startsWith('81c3') ||
        instr.bytes.startsWith('8d83') ||
        instr.bytes.startsWith('0f84') ||
        instr.bytes.startsWith('83bb')
      ) {
        // add ebx, ????, lea eax, ???, je $addr - common with variable arg in our x86 examples
        const opcodeLength = 4;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      } else if (
        instr.bytes.startsWith('e8') ||
        instr.bytes.startsWith('7e')
      ) {
        // x86 call a relative function address or relative jump
        const opcodeLength = 2;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      }
    } else if (arch === 'arm') {
      if (
        instr.opcode.startsWith('bl ') ||
        instr.opcode.startsWith('blx ') ||
        instr.opcode.startsWith('b.w ')
      ) {
        // Preserve the BL parts but mask the address - quite tricky!
        instrPattern = instr.bytes.replace(/^..f...(.).$/i, "??f???$1?");
      } else if (/^ldr[a-z]*(\.w)? [^,]+, \[pc/i.test(instr.opcode)) {
        // Literal pool load - the offset moves with the pool layout, so it varies with
        // every build. Thumb T1 encodes the imm8 as the entire low byte.
        instrPattern = instr.bytes.length === 4
          ? '??' + instr.bytes.slice(2)
          : '?'.repeat(instr.bytes.length);
      } else if (instr.bytes.length === 8 && /^(ldr|str)[a-z]*\.w /i.test(instr.opcode)) {
        // Wide load/store with a 12-bit immediate: these read fields whose offsets shift
        // between versions. The immediate is the 3rd byte plus the low nibble of the 4th.
        instrPattern = instr.bytes.replace(/^(....)..(.).$/i, "$1??$2?");
      } else if (instr.type === 'cjmp' && instr.bytes.length === 4) {
        // Thumb B<cond> T1 - the branch offset is the entire low byte
        instrPattern = '??' + instr.bytes.slice(2);
      }
    } else if (arch === 'arm64') {
      if (instr.opcode.startsWith('bl ')) {
        // Preserve the BL parts but mask the address - quite tricky!
        instrPattern = instr.bytes.replace(/^......9(.)$/i, "??????9$1");
      } else if (instr.opcode.startsWith('b ')) {
        // Branch opcode here is the _last_ 2 bytes
        const opcodeLength = 2;
        instrPattern = '?'.repeat(instr.bytes.length - opcodeLength) + instr.bytes.slice(-opcodeLength);
      } else if (instr.opcode.startsWith('b.')) {
        // Conditional branch - the 19-bit offset varies with the size of the code it
        // jumps over, so we keep only the opcode byte and the condition (the low 4 bits).
        instrPattern = instr.bytes.replace(/^.(.)....(..)$/i, "?$1????$2");
      } else if (instr.opcode.startsWith('adrp ') || instr.opcode.startsWith('adr ')) {
        // First 5 bits (confusingly 2nd nibble) are target register
        instrPattern = instr.bytes.replace(/^.(.)......$/i, "?$1??????");
      } else if (instr.opcode.startsWith('add ')) {
        // Add a value to a register - first 10 bits are target registers, last 9 bits are fixed-ish
        instrPattern = instr.bytes.replace(/^(..)....(..)$/i, "$1????$2");
      } else if (instr.opcode.startsWith('ldr ')) {
        // Load - first 10 bits are target registers, last 10 bits are fixed
        instrPattern = instr.bytes.replace(/^(..)....(..)$/i, "$1????$2");
      }
    } else if (arch === 'x64') {
      if (instr.bytes.startsWith('e8')) {
        // x64 call to a relative function address
        const opcodeLength = 2;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      } else if (instr.bytes.startsWith('0f84')) {
        // je $addr
        const opcodeLength = 4;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      } else if (instr.bytes.startsWith('488d15')) {
        // LEA $relative-addr
        const opcodeLength = 6;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      } else if (instr.bytes.startsWith('e9')) {
        // JMP
        const opcodeLength = 2;
        instrPattern = instr.bytes.slice(0, opcodeLength) + '?'.repeat(instr.bytes.length - opcodeLength);
      } else if (/\brip\b/.test(instr.opcode)) {
        // Anything addressed relative to RIP - stack guard reads, global loads and so on.
        // The 32-bit displacement moves with every build, so only the operand itself is
        // masked: REX prefix (optional), opcode (1-2 bytes) and ModRM come first.
        let prefixBytes = 0;
        const byteAt = (index: number) => parseInt(instr.bytes.slice(index * 2, (index * 2) + 2), 16);

        if (byteAt(0) >= 0x40 && byteAt(0) <= 0x4f) prefixBytes++; // REX
        if (byteAt(prefixBytes) === 0x0f) prefixBytes++; // Two-byte opcode escape
        prefixBytes += 2; // Opcode & ModRM

        const displacementStart = prefixBytes * 2;
        if (instr.bytes.length >= displacementStart + 8) {
          instrPattern = instr.bytes.slice(0, displacementStart)
            + '????????'
            + instr.bytes.slice(displacementStart + 8);
        }
      }
    }

    return instrPattern;
}

function formatPattern(pattern: string) {
  let trimmed = pattern.replace(/\?+$/, ''); // Remove trailing ?s, they're invalid (and useless)

  // Trimming can leave a dangling nibble, and patterns have to be whole bytes:
  if (trimmed.length % 2 === 1) trimmed = trimmed.slice(0, -1);

  return trimmed
    .replace(/(..)/g, '$1 ') // Space separate hex pairs
    .trim();
}

// Matches the memory operand of a load, in any of Radare2's per-architecture formats:
// `[x19, 0x50]` (arm64/arm) or `qword [r14 + 0x50]` (x86).
const MEMORY_OPERAND_REGEX = /\[\s*([a-z][a-z0-9]*)\s*(?:[,+]\s*(0x[0-9a-f]+|\d+))?\s*\]/i;

const STACK_REGISTERS = ['sp', 'esp', 'rsp', 'ebp', 'rbp', 'pc', 'rip'];

const CALL_TYPES = ['call', 'ucall', 'bl', 'blx', 'jal'];

// A field accessor does nothing but read one field and return, so it's always tiny
const MAX_ACCESSOR_BYTES = 128;

function parseMemoryOperand(opcode: string) {
  const match = opcode?.match(MEMORY_OPERAND_REGEX);
  if (!match) return undefined;
  return {
    base: match[1].toLowerCase(),
    displacement: match[2] ? Number(match[2]) : 0
  };
}

const isFieldLoad = (instr, displacement?: number) => {
  const operand = parseMemoryOperand(instr.opcode);
  if (!operand || STACK_REGISTERS.includes(operand.base)) return false;
  return displacement === undefined
    ? operand.displacement !== 0
    : operand.displacement === displacement;
};

/**
 * Reads the struct field offset out of a one-line accessor function, e.g. the
 * `return ctx->current_cert;` of X509_STORE_CTX_get_current_cert.
 */
export async function getAccessorFieldOffset(r2: R2Pipe, symbol): Promise<number> {
  await r2.cmd(`af @ ${symbol.vaddr}`);
  const instructions = await r2.cmdj(`pDj ${symbol.size} @ ${symbol.vaddr}`);

  let offset: number | undefined;
  for (const instr of instructions) {
    if (instr.type === 'ret') break;
    // x86 loads the argument off the stack first, so we want the last field load
    if (isFieldLoad(instr)) offset = parseMemoryOperand(instr.opcode)!.displacement;
  }

  if (offset === undefined) {
    throw new Error(`Could not find a field load in accessor ${symbol.name}`);
  }
  return offset;
}

/**
 * Finds a one-line field accessor by looking at what an anchor function calls.
 *
 * Needed on macOS, where identical-code-folding merges these tiny accessors together so the
 * name we want is gone from the symbol table, even though the function itself is still there
 * and still called. Since we already know the field offset, the accessor is unmistakable:
 * it loads that field from its first argument and returns.
 */
export async function findFieldAccessorInAnchor(
  r2: R2Pipe,
  anchorSymbol,
  fieldOffset: number,
  anchorInstructions = 100
): Promise<number> {
  await r2.cmd(`af @ ${anchorSymbol.vaddr}`);
  const instructions = await r2.cmdj(`pDj ${anchorInstructions} @ ${anchorSymbol.vaddr}`);

  const callTargets = (Array.isArray(instructions) ? instructions : [])
    .filter((instr) => CALL_TYPES.includes(instr.type) && typeof instr.jump === 'number')
    .map((instr) => instr.jump);

  const matches = new Set<number>();

  for (const target of new Set(callTargets)) {
    await r2.cmd(`af @ ${target}`);
    const info = (await r2.cmdj(`afij @ ${target}`))?.[0];

    // Apple builds wrap even these one-liners in a stack-protector prologue, so the load
    // isn't necessarily the first instruction - but the function is still tiny, and does
    // nothing beyond reading the field and returning it.
    if (!info?.size || info.size > MAX_ACCESSOR_BYTES) continue;

    const body = await r2.cmdj(`pDj ${info.size} @ ${target}`);
    if (!Array.isArray(body)) continue;

    const readsField = body.some((instr) => isFieldLoad(instr, fieldOffset));
    const returns = body.some((instr) => instr.type === 'ret');

    if (readsField && returns) matches.add(target);
  }

  if (matches.size !== 1) {
    throw new Error(
      `Found ${matches.size} accessors for field +0x${fieldOffset.toString(16)} called by ${anchorSymbol.name}`
    );
  }

  return [...matches][0];
}

/**
 * Builds a pattern matching the instruction that loads a given struct field within an
 * anchor function. Used where the accessor has been inlined away (all release builds)
 * so that the field offset has to be recovered from the calling code instead.
 *
 * The pattern is extended with following instructions until it matches only once within
 * the window that the runtime will scan.
 */
export async function generateFieldLoadSignature(
  r2: R2Pipe,
  anchorSymbol,
  fieldOffset: number,
  arch: Arch,
  scanBytes: number,
  minimumBytes: number = 0
): Promise<string> {
  await r2.cmd(`af @ ${anchorSymbol.vaddr}`);
  const instructions = await r2.cmdj(`pDj ${anchorSymbol.size} @ ${anchorSymbol.vaddr}`);

  const loadIndexes = instructions
    .map((instr, i) => isFieldLoad(instr, fieldOffset) ? i : -1)
    .filter(i => i !== -1);

  if (loadIndexes.length !== 1) {
    throw new Error(
      `Found ${loadIndexes.length} loads of field +0x${fieldOffset.toString(16)} in ${anchorSymbol.name} - expected exactly one`
    );
  }

  const scanWindow = await readBytes(r2, anchorSymbol.vaddr, scanBytes);

  for (let length = 1; loadIndexes[0] + length <= instructions.length; length++) {
    const pattern = formatPattern(
      instructions
        .slice(loadIndexes[0], loadIndexes[0] + length)
        .map(instr => maskInstruction(instr, arch))
        .join('')
    );

    // A pattern that's unique here can still collide with the equivalent pattern generated
    // from another build, so callers can demand a minimum length for extra context.
    const patternBytes = (pattern.length + 1) / 3;
    if (patternBytes >= minimumBytes && countPatternMatchesIn(scanWindow, pattern) === 1) {
      return pattern;
    }
  }

  throw new Error(`Could not build a unique field load pattern within ${anchorSymbol.name}`);
}

export async function readBytes(r2: R2Pipe, address: number, length: number): Promise<Buffer> {
  return Buffer.from((await r2.cmd(`p8 ${length} @ ${address}`)).trim(), 'hex');
}

/** Byte-level (unaligned) pattern search, matching what Frida's Memory.scanSync does. */
export function countPatternMatchesIn(haystack: Buffer, fridaPattern: string): number {
  const nibbles = fridaPattern.replace(/ /g, '');
  const length = nibbles.length / 2;

  let count = 0;
  for (let start = 0; start + length <= haystack.length; start++) {
    let matched = true;
    for (let i = 0; i < length && matched; i++) {
      const high = nibbles[i * 2];
      const low = nibbles[(i * 2) + 1];
      const byte = haystack[start + i];
      if (high !== '?' && parseInt(high, 16) !== (byte >> 4)) matched = false;
      if (low !== '?' && parseInt(low, 16) !== (byte & 0xf)) matched = false;
    }
    if (matched) count++;
  }
  return count;
}

// Radare2 renamed the search result address field from 'offset' to 'addr' in more
// recent versions, so we accept either:
const matchAddress = (match: { offset?: number, addr?: number }) => match.offset ?? match.addr;

export async function findUniquePatternAddress(r2: R2Pipe, fridaPattern: string): Promise<number> {
  const r2Pattern = fridaPatternToR2Pattern(fridaPattern);
  const matches = await r2.cmdj(`/xj ${r2Pattern}`);
  if (matches?.length > 1) {
    throw new Error(`Pattern ${fridaPattern} matched ${matches?.length ?? 0} times.`);
  }
  return matchAddress(matches[0] ?? {});
}

export async function countPatternMatches(r2: R2Pipe, fridaPattern: string): Promise<number> {
  return (await findPatternAddresses(r2, fridaPattern)).length;
}

export async function findPatternAddresses(r2: R2Pipe, fridaPattern: string): Promise<number[]> {
  const r2Pattern = fridaPatternToR2Pattern(fridaPattern);
  const matches = await r2.cmdj(`/xj ${r2Pattern}`);
  return Array.isArray(matches) ? matches.map(matchAddress) : [];
}

/**
 * Combines two patterns into one that matches everything either matched, by wildcarding
 * only the nibbles where they disagree. Where they're different lengths we merge just the
 * common prefix, since that's the most either can guarantee about the other's builds.
 *
 * Trailing wildcards are dropped, so merging patterns that diverge towards the end
 * naturally yields a shorter pattern covering just the part they agree on.
 */
export function mergePatterns(a: string, b: string): string | undefined {
  const left = a.replace(/ /g, '');
  const right = b.replace(/ /g, '');
  const length = Math.min(left.length, right.length);

  const merged = Array.from(left.slice(0, length), (nibble, i) => nibble === right[i] ? nibble : '?').join('');
  const trimmed = formatPattern(merged);

  return countLiteralNibbles(trimmed) >= MIN_MERGED_LITERAL_NIBBLES ? trimmed : undefined;
}

/**
 * How much fixed information a merged pattern has to keep. Each literal nibble pins down 4
 * bits, so at this floor a pattern matches uniformly random bytes with probability 16^-40,
 * i.e. ~1e-42 expected hits across a 12MB library. That's far below the point where the
 * empirical 'exactly one match everywhere' check could be passing by luck, and it keeps
 * merged patterns as discriminating as the least specific unmerged one.
 */
const MIN_MERGED_LITERAL_NIBBLES = 40;

export const countLiteralNibbles = (pattern: string) =>
  pattern.replace(/[ ?]/g, '').length;

const escapeByte = (byte: number) => `\\x${byte.toString(16).padStart(2, '0')}`;

/**
 * Compiles a pattern to a regex, which is dramatically faster than scanning byte by byte
 * when checking candidate patterns against whole libraries.
 */
export function compilePattern(fridaPattern: string): RegExp {
  const nibbles = fridaPattern.replace(/ /g, '');
  let source = '';

  for (let i = 0; i < nibbles.length; i += 2) {
    const high = nibbles[i];
    const low = nibbles[i + 1];

    if (high !== '?' && low !== '?') {
      source += escapeByte(parseInt(high + low, 16));
    } else if (high !== '?') {
      const base = parseInt(high, 16) << 4;
      source += `[${escapeByte(base)}-${escapeByte(base + 15)}]`;
    } else if (low !== '?') {
      const options = Array.from({ length: 16 }, (_, v) => escapeByte((v << 4) | parseInt(low, 16)));
      source += `[${options.join('')}]`;
    } else {
      source += '[\\s\\S]';
    }
  }

  return new RegExp(source, 'g');
}

/**
 * Finds the offsets of all (possibly overlapping) matches of a pattern in a buffer.
 * Stops early at `limit`, since callers only ever need to distinguish 'one match' from
 * 'a handful' from 'hopelessly broad'.
 */
export function findPatternMatchesInBuffer(haystack: string, pattern: RegExp, limit = 8): number[] {
  pattern.lastIndex = 0;
  const matches: number[] = [];
  let match: RegExpExecArray | null;
  while (matches.length < limit && (match = pattern.exec(haystack)) !== null) {
    matches.push(match.index);
    pattern.lastIndex = match.index + 1; // Overlapping matches count separately
  }
  return matches;
}

export function fridaPatternToR2Pattern(fridaPattern: string): string {
  return fridaPattern.replace(/ /g, '').replace(/\?/g, '.');
}

export async function testSignature(r2: R2Pipe, fridaPattern: string): Promise<number> {
  const testMatch = await r2.cmdj(`/xj ${fridaPatternToR2Pattern(fridaPattern)}`);
  return testMatch.length;
}

export async function testSignatureWithinAnchor(r2: R2Pipe, anchorPattern: string, fridaPattern: string): Promise<number> {
  return (await findSignatureWithinAnchor(r2, anchorPattern, fridaPattern)).length;
}

/**
 * Finds the addresses matching a pattern that are also the target of a call made within
 * the given anchor function - used to pin down functions too short to match uniquely.
 */
export async function findSignatureWithinAnchor(r2: R2Pipe, anchorPattern: string, fridaPattern: string): Promise<number[]> {
  const anchorSize = 100;
  const anchorAddress = await findUniquePatternAddress(r2, anchorPattern);

  if (!anchorAddress) return [];

  const instructions = await r2.cmdj(`pDj ${anchorSize} @ ${anchorAddress}`);

  if (!Array.isArray(instructions)) return [];

  // Find all function calls in the anchor:
  const callTargets: number[] = [];
  for (const instr of instructions) {
    if (CALL_TYPES.includes(instr.type) && typeof instr.jump === 'number') {
      callTargets.push(instr.jump);
    }
  }

  const unanchoredMatches = await findPatternAddresses(r2, fridaPattern);

  return unanchoredMatches.filter((address) => callTargets.includes(address));
}


export async function loadBin(libPath: string): Promise<R2Pipe> {
  return R2Pipe.open(libPath, [
    // Skip some analysis, drops loading time from ~40s to ~1s:
    '-e', 'bin.strings=false',
    '-e', 'bin.dbginfo=false',
    '-e', 'bin.relocs=false'
  ]);
}
