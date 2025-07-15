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
  "arm64": 28
};

export async function generateSignatureForAddress(r2, symbol, arch: Arch) {
  const bytesToFingerprint = Math.min(PREFERRED_FINGERPRINT_BYTES[arch], symbol.size);

  const address = symbol.vaddr;
  await r2.cmd(`af @ ${address}`); // Analyze the function first (some required to parse it correctly)
  let instructions = await r2.cmdj(`pDj ${bytesToFingerprint} @ ${address}`);

  // Instructions have variable lengths, we might get a broken partial one, which breaks
  // parsing (and can even break it on the _previous_ instruction) so we drop all
  // invalid & following instructions:
  const invalidIndex = instructions.findIndex(instr => instr.type === 'invalid');
  if (invalidIndex !== -1) {
    console.log(`Dropping ${instructions.length - invalidIndex} invalid/partial instructions`);
    instructions = instructions.slice(0, invalidIndex);
  }

  if (!instructions || instructions.length === 0) {
    throw new Error(`Could not disassemble ${symbol.name} at ${address}.`);
  }

  let pattern: string = '';

  for (let i = 0; i < instructions.length; i++) {
    const instr = instructions[i];

    // For some instructions (differs per architecture) we mask certain arguments to make sure
    // we're flexible about very common & highly variable arguments. It's OK to have a few
    // variations, but we don't want a variation for every single build, or it'd be likely that
    // new builds would never match.
    let instrPattern = instr.bytes;
    if (arch === 'x86') {
      if (
        instr.bytes.startsWith('81c3') ||
        instr.bytes.startsWith('8d83') ||
        instr.bytes.startsWith('0f84')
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
      if (instr.opcode.startsWith('bl ')) {
        // Preserve the BL parts but mask the address - quite tricky!
        instrPattern = instr.bytes.replace(/^..f...(.).$/i, "??f???$1?");
      }
    } else if (arch === 'arm64') {
      if (instr.opcode.startsWith('bl ')) {
        // Preserve the BL parts but mask the address - quite tricky!
        instrPattern = instr.bytes.replace(/^......9(.)$/i, "??????9$1");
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
      }
    }

    pattern += instrPattern;
  }

  return pattern.replace(/(..)/g, '$1 ').trim();
}

export async function findUniquePatternAddress(r2: R2Pipe, fridaPattern: string): Promise<number> {
  const r2Pattern = fridaPatternToR2Pattern(fridaPattern);
  const matches = await r2.cmdj(`/xj ${r2Pattern}`);
  if (matches?.length > 1) {
    throw new Error(`Pattern ${fridaPattern} matched ${matches?.length ?? 0} times.`);
  }
  return matches[0]?.offset;
}

export async function countPatternMatches(r2: R2Pipe, fridaPattern: string): Promise<number> {
  const r2Pattern = fridaPatternToR2Pattern(fridaPattern);
  const matches = await r2.cmdj(`/xj ${r2Pattern}`);
  return Array.isArray(matches) ? matches.length : 0;
}

export function fridaPatternToR2Pattern(fridaPattern: string): string {
  return fridaPattern.replace(/ /g, '').replace(/\?/g, '.');
}

export async function testSignature(r2: R2Pipe, fridaPattern: string): Promise<number> {
  const testMatch = await r2.cmdj(`/xj ${fridaPatternToR2Pattern(fridaPattern)}`);
  return testMatch.length;
}

export async function testSignatureWithinAnchor(r2: R2Pipe, anchorPattern: string, fridaPattern: string): Promise<number> {
  const anchorSize = 100;
  const anchorAddress = await findUniquePatternAddress(r2, anchorPattern);

  if (!anchorAddress) return 0;

  const instructions = await r2.cmdj(`pDj ${anchorSize} @ ${anchorAddress}`);

  if (!Array.isArray(instructions)) return 0;

  // Find all function calls in the anchor:
  const callTargets: number[] = [];
  for (const instr of instructions) {
    if (
      instr.type === 'call' ||
      instr.type === 'ucall' ||
      instr.type === 'bl' ||
      instr.type === 'blx' ||
      instr.type === 'jal'
    ) {
      if (typeof instr.jump === 'number') {
        callTargets.push(instr.jump);
      }
    }
  }

  const r2Pattern = fridaPatternToR2Pattern(fridaPattern);
  const unanchoredMatches = await r2.cmdj(`/xj ${r2Pattern}`);

  return unanchoredMatches.filter((({ offset }) => callTargets.includes(offset))).length;
}


export async function loadBin(libPath: string): Promise<R2Pipe> {
  return R2Pipe.open(libPath, [
    // Skip some analysis, drops loading time from ~40s to ~1s:
    '-e', 'bin.strings=false',
    '-e', 'bin.dbginfo=false',
    '-e', 'bin.relocs=false'
  ]);
}
