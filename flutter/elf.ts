// Flutter's symbols.zip libflutter.so files are mostly DWARF - typically ~88% of the file.
// We only ever need the symbol table and the mapped code, and Radare2 is run with
// bin.dbginfo=false anyway, so we drop the debug sections on download to keep the local
// cache to a sensible size.

const SHT_NULL = 0;
const SHT_NOBITS = 8;
const SHF_ALLOC = 0x2;
const SHF_EXECINSTR = 0x4;

const KEPT_NON_ALLOC_SECTIONS = ['.symtab', '.strtab', '.shstrtab'];

interface SectionHeader {
    nameOffset: number;
    type: number;
    flags: bigint;
    addr: bigint;
    offset: bigint;
    size: bigint;
    link: number;
    info: number;
    align: bigint;
    entSize: bigint;
}

const align8 = (value: number) => value + ((8 - (value % 8)) % 8);

function readElfHeader(elf: Buffer) {
    if (elf.readUInt32BE(0) !== 0x7f454c46) throw new Error('Not an ELF file');

    const is64Bit = elf[4] === 2;
    if (elf[5] !== 1) throw new Error('Only little-endian ELF files are supported');

    const headerSize = is64Bit ? 0x40 : 0x34;
    if (elf.length < headerSize) throw new Error('Truncated ELF header');

    const readAddr = (offset: number) => is64Bit
        ? elf.readBigUInt64LE(offset)
        : BigInt(elf.readUInt32LE(offset));

    const tableBase = is64Bit ? 0x36 : 0x2a;

    return {
        is64Bit,
        phOffset: Number(readAddr(is64Bit ? 0x20 : 0x1c)),
        shOffset: Number(readAddr(is64Bit ? 0x28 : 0x20)),
        phEntSize: elf.readUInt16LE(tableBase),
        phNum: elf.readUInt16LE(tableBase + 2),
        shEntSize: elf.readUInt16LE(tableBase + 4),
        shNum: elf.readUInt16LE(tableBase + 6),
        shStrIndex: elf.readUInt16LE(tableBase + 8)
    };
}

function readSectionHeaders(elf: Buffer): SectionHeader[] {
    const { is64Bit, shOffset, shEntSize, shNum } = readElfHeader(elf);

    const sections: SectionHeader[] = [];
    for (let i = 0; i < shNum; i++) {
        const base = shOffset + (i * shEntSize);
        sections.push(is64Bit
            ? {
                nameOffset: elf.readUInt32LE(base),
                type: elf.readUInt32LE(base + 4),
                flags: elf.readBigUInt64LE(base + 8),
                addr: elf.readBigUInt64LE(base + 16),
                offset: elf.readBigUInt64LE(base + 24),
                size: elf.readBigUInt64LE(base + 32),
                link: elf.readUInt32LE(base + 40),
                info: elf.readUInt32LE(base + 44),
                align: elf.readBigUInt64LE(base + 48),
                entSize: elf.readBigUInt64LE(base + 56)
            }
            : {
                nameOffset: elf.readUInt32LE(base),
                type: elf.readUInt32LE(base + 4),
                flags: BigInt(elf.readUInt32LE(base + 8)),
                addr: BigInt(elf.readUInt32LE(base + 12)),
                offset: BigInt(elf.readUInt32LE(base + 16)),
                size: BigInt(elf.readUInt32LE(base + 20)),
                link: elf.readUInt32LE(base + 24),
                info: elf.readUInt32LE(base + 28),
                align: BigInt(elf.readUInt32LE(base + 32)),
                entSize: BigInt(elf.readUInt32LE(base + 36))
            }
        );
    }

    return sections;
}

/**
 * The executable section contents, concatenated - the same bytes the Frida script scans
 * when it searches the module's r-x ranges.
 */
export function getExecutableBytes(elf: Buffer): Buffer {
    return Buffer.concat(
        readSectionHeaders(elf)
            .filter(section => (section.flags & BigInt(SHF_EXECINSTR)) && section.type !== SHT_NOBITS)
            .map(section => elf.subarray(Number(section.offset), Number(section.offset + section.size)))
    );
}

/**
 * Rewrites an ELF file with all non-allocated sections except the symbol table removed.
 *
 * Dropped sections keep their section header (emptied, as SHT_NOBITS) rather than being
 * removed outright, so that every section index stays valid and no symbol st_shndx or
 * sh_link value needs remapping.
 */
export function stripDebugSections(elf: Buffer): Buffer {
    const { is64Bit, phOffset, phNum, phEntSize, shEntSize, shNum, shStrIndex } = readElfHeader(elf);
    const sections = readSectionHeaders(elf);

    const nameTableOffset = Number(sections[shStrIndex].offset);
    const nameOf = (section: SectionHeader) => {
        const start = nameTableOffset + section.nameOffset;
        const end = elf.indexOf(0, start);
        return elf.toString('ascii', start, end);
    };

    const moved: number[] = [];
    const dropped: number[] = [];
    sections.forEach((section, i) => {
        if (i === 0 || section.type === SHT_NULL) return;
        if (section.flags & BigInt(SHF_ALLOC)) return;

        if (KEPT_NON_ALLOC_SECTIONS.includes(nameOf(section))) moved.push(i);
        else dropped.push(i);
    });

    // Everything we're keeping in place has to survive intact, and the program headers
    // must stay mapped, so we keep the file verbatim up to the end of all of that:
    let retainedLength = phOffset + (phNum * phEntSize);
    sections.forEach((section, i) => {
        if (dropped.includes(i) || moved.includes(i)) return;
        if (section.type === SHT_NULL || section.type === SHT_NOBITS) return;
        retainedLength = Math.max(retainedLength, Number(section.offset + section.size));
    });

    const chunks: Buffer[] = [elf.subarray(0, retainedLength)];
    let length = retainedLength;

    const append = (data: Buffer) => {
        const padding = align8(length) - length;
        if (padding > 0) {
            chunks.push(Buffer.alloc(padding));
            length += padding;
        }
        const offset = length;
        chunks.push(data);
        length += data.length;
        return offset;
    };

    for (const i of moved) {
        const section = sections[i];
        const start = Number(section.offset);
        section.offset = BigInt(append(elf.subarray(start, start + Number(section.size))));
    }

    for (const i of dropped) {
        sections[i].type = SHT_NOBITS;
        sections[i].offset = BigInt(length);
        sections[i].size = 0n;
    }

    const sectionTable = Buffer.alloc(shNum * shEntSize);
    sections.forEach((section, i) => {
        const base = i * shEntSize;
        if (is64Bit) {
            sectionTable.writeUInt32LE(section.nameOffset, base);
            sectionTable.writeUInt32LE(section.type, base + 4);
            sectionTable.writeBigUInt64LE(section.flags, base + 8);
            sectionTable.writeBigUInt64LE(section.addr, base + 16);
            sectionTable.writeBigUInt64LE(section.offset, base + 24);
            sectionTable.writeBigUInt64LE(section.size, base + 32);
            sectionTable.writeUInt32LE(section.link, base + 40);
            sectionTable.writeUInt32LE(section.info, base + 44);
            sectionTable.writeBigUInt64LE(section.align, base + 48);
            sectionTable.writeBigUInt64LE(section.entSize, base + 56);
        } else {
            sectionTable.writeUInt32LE(section.nameOffset, base);
            sectionTable.writeUInt32LE(section.type, base + 4);
            sectionTable.writeUInt32LE(Number(section.flags), base + 8);
            sectionTable.writeUInt32LE(Number(section.addr), base + 12);
            sectionTable.writeUInt32LE(Number(section.offset), base + 16);
            sectionTable.writeUInt32LE(Number(section.size), base + 20);
            sectionTable.writeUInt32LE(section.link, base + 24);
            sectionTable.writeUInt32LE(section.info, base + 28);
            sectionTable.writeUInt32LE(Number(section.align), base + 32);
            sectionTable.writeUInt32LE(Number(section.entSize), base + 36);
        }
    });

    const newSectionTableOffset = append(sectionTable);

    const result = Buffer.concat(chunks, length);
    if (is64Bit) result.writeBigUInt64LE(BigInt(newSectionTableOffset), 0x28);
    else result.writeUInt32LE(newSectionTableOffset, 0x20);

    return result;
}
