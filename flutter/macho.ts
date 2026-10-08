// Apple platforms split what Android keeps in one file: the framework that ships in an app
// is stripped, and the symbols live in a separate dSYM. Both are shipped in the same archive,
// so we read addresses from the dSYM and the code itself from the framework.

const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;

const MH_MAGIC_64 = 0xfeedfacf;
const MH_MAGIC_32 = 0xfeedface;

const LC_SYMTAB = 0x2;
const LC_SEGMENT_32 = 0x1;
const LC_SEGMENT_64 = 0x19;

const VM_PROT_EXECUTE = 0x4;

const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM64 = 0x0100000c;
const CPU_TYPE_ARM = 12;

const CPU_TYPE_NAMES: { [cpuType: number]: string } = {
    [CPU_TYPE_X86_64]: 'x64',
    [CPU_TYPE_ARM64]: 'arm64',
    [CPU_TYPE_ARM]: 'arm'
};

// Only symbols defined in a section are of interest - undefined imports have no address.
const N_TYPE = 0x0e;
const N_SECT = 0xe;
const N_STAB = 0xe0;

export const isFatBinary = (binary: Buffer) => {
    if (binary.length < 8) return false;
    const magic = binary.readUInt32BE(0);
    return magic === FAT_MAGIC || magic === FAT_MAGIC_64;
};

/**
 * Splits a universal binary, returning the slice for one architecture. Thin binaries are
 * returned unchanged, so callers can treat every Mach-O the same way.
 */
export function sliceFatBinary(binary: Buffer, arch: string): Buffer | undefined {
    if (!isFatBinary(binary)) return binary;

    const is64Bit = binary.readUInt32BE(0) === FAT_MAGIC_64;
    const count = binary.readUInt32BE(4);
    const entrySize = is64Bit ? 32 : 20;

    for (let i = 0; i < count; i++) {
        const base = 8 + (i * entrySize);
        const cpuType = binary.readUInt32BE(base);
        const offset = is64Bit
            ? Number(binary.readBigUInt64BE(base + 8))
            : binary.readUInt32BE(base + 8);
        const size = is64Bit
            ? Number(binary.readBigUInt64BE(base + 16))
            : binary.readUInt32BE(base + 12);

        if (CPU_TYPE_NAMES[cpuType] === arch) {
            return binary.subarray(offset, offset + size);
        }
    }

    return undefined;
}

function readMachHeader(binary: Buffer) {
    const magic = binary.readUInt32LE(0);
    if (magic !== MH_MAGIC_64 && magic !== MH_MAGIC_32) {
        throw new Error(`Not a little-endian Mach-O binary (magic 0x${magic.toString(16)})`);
    }
    const is64Bit = magic === MH_MAGIC_64;
    return {
        is64Bit,
        commandCount: binary.readUInt32LE(16),
        firstCommand: is64Bit ? 32 : 28
    };
}

/**
 * The contents of every executable segment, concatenated - the Mach-O equivalent of the
 * r-x ranges the Frida script scans.
 */
export function getExecutableBytes(binary: Buffer): Buffer {
    const { is64Bit, commandCount, firstCommand } = readMachHeader(binary);
    const segments: Buffer[] = [];

    let offset = firstCommand;
    for (let i = 0; i < commandCount; i++) {
        const command = binary.readUInt32LE(offset);
        const commandSize = binary.readUInt32LE(offset + 4);

        if (command === (is64Bit ? LC_SEGMENT_64 : LC_SEGMENT_32)) {
            const initProt = is64Bit
                ? binary.readInt32LE(offset + 60)
                : binary.readInt32LE(offset + 44);

            if (initProt & VM_PROT_EXECUTE) {
                const fileOffset = is64Bit
                    ? Number(binary.readBigUInt64LE(offset + 40))
                    : binary.readUInt32LE(offset + 32);
                const fileSize = is64Bit
                    ? Number(binary.readBigUInt64LE(offset + 48))
                    : binary.readUInt32LE(offset + 36);

                segments.push(binary.subarray(fileOffset, fileOffset + fileSize));
            }
        }

        offset += commandSize;
    }

    return Buffer.concat(segments);
}

/**
 * Reads the addresses of the given symbols from a Mach-O symbol table.
 *
 * We parse this ourselves rather than shelling out to Radare2 because dSYMs are huge (up to
 * ~450MB) and almost entirely DWARF that we never look at, so this lets us pull out the few
 * addresses we need and drop the rest without ever writing it to disk.
 */
export function readSymbolAddresses(binary: Buffer, wantedNames: string[]): { [name: string]: number } {
    const { is64Bit, commandCount, firstCommand } = readMachHeader(binary);
    const wanted = new Set(wantedNames);
    const found: { [name: string]: number } = {};

    let offset = firstCommand;
    for (let i = 0; i < commandCount; i++) {
        const command = binary.readUInt32LE(offset);
        const commandSize = binary.readUInt32LE(offset + 4);

        if (command === LC_SYMTAB) {
            const symbolOffset = binary.readUInt32LE(offset + 8);
            const symbolCount = binary.readUInt32LE(offset + 12);
            const stringOffset = binary.readUInt32LE(offset + 16);
            const entrySize = is64Bit ? 16 : 12;

            for (let s = 0; s < symbolCount; s++) {
                const entry = symbolOffset + (s * entrySize);
                const type = binary.readUInt8(entry + 4);

                // Skip debug entries and anything without a section-relative address
                if ((type & N_STAB) !== 0) continue;
                if ((type & N_TYPE) !== N_SECT) continue;

                const nameOffset = stringOffset + binary.readUInt32LE(entry);
                const end = binary.indexOf(0, nameOffset);
                const name = binary.toString('utf8', nameOffset, end);

                if (!wanted.has(name)) continue;

                found[name] = is64Bit
                    ? Number(binary.readBigUInt64LE(entry + 8))
                    : binary.readUInt32LE(entry + 8);
            }
        }

        offset += commandSize;
    }

    return found;
}
