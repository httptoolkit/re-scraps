import * as fs from 'fs/promises';
import { delay } from '@httptoolkit/util';
import * as loading from './loading.ts';
import * as analysis from './analysis.ts';
import * as elf from './elf.ts';
import * as macho from './macho.ts';

const ELF_MAGIC = 0x7f454c46;

/** Android ships ELF libraries, Apple platforms Mach-O, and we scan both the same way. */
const getExecutableBytes = (binary: Buffer) => binary.readUInt32BE(0) === ELF_MAGIC
    ? elf.getExecutableBytes(binary)
    : macho.getExecutableBytes(binary);

const libVersions = await loading.getFlutterLibVersions();
console.log('Found Flutter library versions:', libVersions);

await fs.mkdir('./tmp').catch((e) => {
    if (e.code !== 'EEXIST') throw e;
});

const exists = (path: string) => fs.access(path).then(() => true).catch(() => false);

const bins: { [target: string]: Array<string> } = {};

const modes = (process.env.MODES?.split(',') ?? ['debug', 'release']) as loading.Mode[];
const platforms = (process.env.PLATFORMS?.split(',') ?? ['android']) as loading.Platform[];
console.log('Analyzing modes:', modes, 'platforms:', platforms);

type TargetSymbol = { name: string; anchor?: string };

const CERTIFICATE_CALLBACK = 'dart::bin::SSLCertContext::CertificateCallback';
const ACCESSOR = 'X509_STORE_CTX_get_current_cert';

const isApple = (targetType: string) => targetType.startsWith('ios') || targetType.startsWith('macos');

// Mach-O keeps C++ mangling and prefixes C symbols with an underscore, so the names we look
// up differ from the demangled ones Radare2 gives us for Android's ELF libraries.
const MACHO_SYMBOL_NAMES: { [name: string]: string } = {
    'dart::bin::SSLCertContext::CertificateCallback':
        '__ZN4dart3bin14SSLCertContext19CertificateCallbackEiP17x509_store_ctx_st',
    'bssl::x509_to_buffer': '__ZN4bsslL14x509_to_bufferEP7x509_st',
    'i2d_X509': '_i2d_X509',
    'X509_STORE_CTX_get_current_cert': '_X509_STORE_CTX_get_current_cert'
};

// Apple builds emit a stack-protector prologue (loading __stack_chk_guard) that Android's
// don't. It's pure boilerplate, shared with thousands of other functions in the same binary,
// and the defaults stop inside it - short of the `cmp <arg0>, 1` that actually identifies
// CertificateCallback. So Apple targets fingerprint further in, far enough to get past it.
const APPLE_FINGERPRINT_BYTES = { arm64: 44, x64: 48 };

const fingerprintBytesFor = (targetType: string, arch: string) =>
    isApple(targetType) ? APPLE_FINGERPRINT_BYTES[arch] : undefined;

// Which functions survive optimisation differs by platform, so what we can look for - and
// what we have to anchor a search on - varies too:
//
// - X509_STORE_CTX_get_current_cert is inlined in every release build, so there's no
//   function left to call and we recover the field offset instead (see getCurrentCertOffset).
// - i2d_X509 is too small to identify on its own on Android, so it's found via a call site
//   inside x509_to_buffer. macOS inlines x509_to_buffer away entirely, but leaves i2d_X509
//   large enough to match directly, so there we skip the anchor.
const getTargetSymbols = (targetType: string): TargetSymbol[] => {
    const isMacOS = targetType.startsWith('macos');

    // macOS keeps the accessor as a real (if unnamed) function, so there we can call it
    // just as we do for Android debug builds, rather than reading the field ourselves.
    const hasAccessor = !targetType.endsWith('-release') || isMacOS;

    return [
        { name: 'dart::bin::SSLCertContext::CertificateCallback' },
        ...(hasAccessor ? [
            { name: 'X509_STORE_CTX_get_current_cert', anchor: 'dart::bin::SSLCertContext::CertificateCallback' }
        ] : []),
        ...(isMacOS ? [] : [{ name: 'bssl::x509_to_buffer' }]),
        { name: 'i2d_X509', ...(isMacOS ? {} : { anchor: 'bssl::x509_to_buffer' }) }
    ];
};

// These are large downloads, and firing all of them at once just makes the connections
// time out, so we run a fixed-size pool of them instead:
const DOWNLOAD_CONCURRENCY = 4;
const DOWNLOAD_ATTEMPTS = 3;

async function runPooled<T>(tasks: Array<() => Promise<T>>, concurrency: number) {
    const queue = [...tasks];
    const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
        let task: (() => Promise<T>) | undefined;
        while ((task = queue.shift())) await task();
    });
    await Promise.all(workers);
}

const downloadTasks = Object.entries(libVersions).flatMap(([flutterVersion, engineVersion]: any) =>
    loading.getFlutterTargets(flutterVersion, engineVersion, modes, platforms).map((target) => async () => {
        const libPathFor = (arch: string) =>
            `./tmp/${flutterVersion}/${target.type}/${arch}/lib.bin`;
        const symbolPathFor = (arch: string) =>
            `./tmp/${flutterVersion}/${target.type}/${arch}/symbols.json`;

        const missingArchTargets: loading.Arch[] = [];
        for (const arch of Object.keys(target.libs)) {
            bins[`${target.type}/${arch}`] ||= [];
            await fs.mkdir(`./tmp/${flutterVersion}/${target.type}/${arch}`, { recursive: true });

            if (await exists(libPathFor(arch))) {
                console.log(`Using cached version of ${libPathFor(arch)}`);
                bins[`${target.type}/${arch}`].push(libPathFor(arch));
            } else {
                missingArchTargets.push(arch as loading.Arch);
            }
        }

        if (missingArchTargets.length === 0) return;

        const wantedSymbols = getTargetSymbols(target.type)
            .map(s => MACHO_SYMBOL_NAMES[s.name])
            .filter(Boolean);

        for (let attempt = 1; ; attempt++) {
            try {
                const libFiles = await loading.getLibFiles(target, missingArchTargets, wantedSymbols);
                for (const [arch, libFile] of Object.entries(libFiles)) {
                    await fs.writeFile(libPathFor(arch), libFile.code);
                    if (libFile.symbols) {
                        await fs.writeFile(symbolPathFor(arch), JSON.stringify(libFile.symbols, null, 2));
                    }
                    bins[`${target.type}/${arch}`].push(libPathFor(arch));
                    console.log(`Flutter library downloaded for version: ${flutterVersion}, target: ${target.type}/${arch}`);
                }
                return;
            } catch (e) {
                // Apple artifacts only took their current shape once dSYMs moved into the
                // xcframework, so older releases simply don't publish what we need. Those
                // versions are skipped; anything else is a real failure.
                if (isApple(target.type) && ((e as any).status === 404 || (e as any).missingSymbolsOnly)) {
                    console.log(`Skipping ${target.type} for ${flutterVersion} - no symbols published (${(e as Error).message.split('.')[0]})`);
                    for (const arch of missingArchTargets) {
                        bins[`${target.type}/${arch}`] =
                            bins[`${target.type}/${arch}`].filter(p => p !== libPathFor(arch));
                    }
                    return;
                }

                if (attempt >= DOWNLOAD_ATTEMPTS) throw e;
                console.warn(`Download of ${target.url} failed (attempt ${attempt}), retrying:`, (e as Error).message);
                await delay(2000 * attempt);
            }
        }
    })
);

await runPooled(downloadTasks, DOWNLOAD_CONCURRENCY);

// On Apple platforms i2d_X509 was inlined away until Flutter 3.22 - with no way to
// DER-encode the certificate there's nothing to hook, so those builds are dropped rather
// than failing the run. Everything the hook needs has to be present, or the version is
// simply not supportable.
for (const [target, libPaths] of Object.entries(bins)) {
    const [platform] = target.split('/');
    if (!isApple(platform)) continue;

    // The accessor is never expected in the dSYM - on macOS it survives only as a folded,
    // unnamed function that we locate by shape later on.
    const required = getTargetSymbols(platform)
        .filter(s => s.name !== ACCESSOR)
        .map(s => MACHO_SYMBOL_NAMES[s.name]);
    const usable: string[] = [];

    for (const libPath of libPaths) {
        const symbols = JSON.parse(await fs.readFile(libPath.replace(/lib\.bin$/, 'symbols.json'), 'utf8'));
        const missing = required.filter((name) => symbols[name] === undefined);

        if (missing.length > 0) {
            console.log(`Skipping ${libPath} - ${missing} inlined in this build, so it can't be hooked`);
        } else {
            usable.push(libPath);
        }
    }

    bins[target] = usable;
}

// Skipping unsupportable versions is expected, but skipping *everything* means we'd go on
// to "verify" an empty signature set and report success, so that has to be an error.
for (const [target, libPaths] of Object.entries(bins)) {
    if (libPaths.length === 0) {
        throw new Error(`No usable libraries for ${target} - nothing to generate signatures from`);
    }
}

console.log(bins);

// Symbols we only ever scan forwards from, rather than calling. For these the exact entry
// point doesn't matter, so overlapping matches from differently-prologued builds are fine.
// Everything else has to resolve to exactly one address.
const ANCHOR_ONLY_SYMBOLS = ['bssl::x509_to_buffer'];

const patternByteLength = (signature: string) => (signature.length + 1) / 3;


// Release builds inline X509_STORE_CTX_get_current_cert away entirely, so instead of a
// function to call we record the instruction that reads the field, and recover the offset
// from it at runtime. This is matched *within* its anchor, not at the anchor's call sites.
const CURRENT_CERT_FIELD = 'X509_STORE_CTX::current_cert';

// How much of the anchor function the Frida script scans to find that instruction. Every
// CertificateCallback we've seen is under 600 bytes.
const RUNTIME_SCAN_BYTES = 0x400;

// A single Thumb load is only two bytes, which is short enough to collide by chance with the
// equivalent pattern from another build, so we require some following context too.
const MIN_FIELD_PATTERN_BYTES = 4;

const ARCH_BITS: { [arch in loading.Arch]: 32 | 64 } = {
    arm64: 64, x64: 64, arm: 32, x86: 32
};

const OFFSET_CACHE_PATH = './tmp/current-cert-offsets.json';
const offsetCache: { [key: string]: number } = await fs.readFile(OFFSET_CACHE_PATH, 'utf8')
    .then(JSON.parse)
    .catch(() => ({}));

// The field offset is a property of the bundled BoringSSL, not of the build mode or even
// the platform, so we read it from the Android debug build of the same version, where the
// accessor still exists and states the offset unambiguously. The result applies equally to
// iOS and macOS, which is handy since they have no unstripped build to read it from.
async function getCurrentCertOffset(flutterVersion: string, bits: 32 | 64) {
    const cacheKey = `${flutterVersion}/${bits}`;
    if (offsetCache[cacheKey] !== undefined) return offsetCache[cacheKey];

    const libPath = `./tmp/${flutterVersion}/android/${bits === 64 ? 'x64' : 'x86'}/lib.bin`;
    if (!await exists(libPath)) {
        throw new Error(
            `Need ${libPath} to read the ${bits}-bit current_cert offset for ${flutterVersion}. ` +
            `Run with PLATFORMS=android MODES=debug first to populate it.`
        );
    }

    const r2 = await analysis.loadBin(libPath);
    try {
        const symbols = await analysis.getSymbols(r2, ['X509_STORE_CTX_get_current_cert']);
        const offset = await analysis.getAccessorFieldOffset(r2, symbols['X509_STORE_CTX_get_current_cert']);
        offsetCache[cacheKey] = offset;
        await fs.writeFile(OFFSET_CACHE_PATH, JSON.stringify(offsetCache, null, 2));
        return offset;
    } finally {
        await r2.quit();
    }
}

type AnchorMode = 'call-target' | 'within';
const signatures: {
    [target: string]: {
        [method: string]: { anchor?: string, anchorMode?: AnchorMode, signatures: Array<string> }
    }
} = {};

for (const [target, libPaths] of Object.entries(bins)) {
    const [_platform, arch] = target.split('/');

    console.log(`\n\n***\n* Analyzing ${libPaths.length} binaries for target: ${target}\n***`);
    signatures[target] ||= {};

    for (const libPath of libPaths) {
        console.log(`---\nAnalyzing ${libPath}`);
        let r2;
        try {
            console.log('Loading binary');
            r2 = await analysis.loadBin(libPath);
            console.log('Binary loaded. Searching for symbols...');

            const targetSymbols = getTargetSymbols(_platform);

            // Apple binaries ship stripped, so their addresses were taken from the dSYM
            // alongside them at download time.
            const symbolPath = libPath.replace(/lib\.bin$/, 'symbols.json');
            let symbols;

            if (await exists(symbolPath)) {
                const addresses = JSON.parse(await fs.readFile(symbolPath, 'utf8'));

                symbols = await analysis.getSymbolsFromAddresses(
                    r2,
                    addresses,
                    targetSymbols
                        .filter(s => addresses[MACHO_SYMBOL_NAMES[s.name]] !== undefined)
                        .map(s => ({ name: s.name, symbolName: MACHO_SYMBOL_NAMES[s.name] }))
                );

                // On macOS identical-code-folding merges the accessor with other one-line
                // getters, so its name is gone even though the function is still called.
                // We know the field offset, which makes it identifiable by shape.
                const accessor = targetSymbols.find(s => s.name === ACCESSOR);
                if (accessor && !symbols[ACCESSOR]) {
                    const vaddr = await analysis.findFieldAccessorInAnchor(
                        r2,
                        symbols[CERTIFICATE_CALLBACK],
                        await getCurrentCertOffset(libPath.split('/')[2], ARCH_BITS[arch as loading.Arch])
                    );
                    await r2.cmd(`af @ ${vaddr}`);
                    const info = (await r2.cmdj(`afij @ ${vaddr}`))?.[0];
                    symbols[ACCESSOR] = { name: ACCESSOR, vaddr, size: info?.size ?? 0 };
                }
            } else {
                symbols = await analysis.getSymbols(r2, targetSymbols.map(s => s.name));
            }
            console.log('Found symbols:', symbols);

            const fingerprintBytes = fingerprintBytesFor(_platform, arch);

            await Promise.all(
                Object.entries(symbols).map(async ([name, symbol]) => {
                    const signature = await analysis.generateSignatureForAddress(r2, symbol, arch as loading.Arch, fingerprintBytes);
                    console.log(`Generated signature for ${name}:`, signature);

                    const signatureMatches = await analysis.testSignature(r2, signature);
                    if (signatureMatches === 0) {
                        throw new Error(`Signature for ${name} did not match any instructions in ${libPath}.`);
                    }

                    const anchor = targetSymbols.find(s => s.name === name)?.anchor;
                    signatures[target][name] ||= { signatures: [] };
                    if (anchor) {
                        signatures[target][name].anchor = anchor;
                    }

                    if (!signatures[target][name].signatures.includes(signature)) {
                        signatures[target][name].signatures.push(signature);
                    }
                })
            );

            if (!targetSymbols.some(s => s.name === ACCESSOR)) {
                const flutterVersion = libPath.split('/')[2];
                const fieldOffset = await getCurrentCertOffset(flutterVersion, ARCH_BITS[arch as loading.Arch]);

                const fieldSignature = await analysis.generateFieldLoadSignature(
                    r2,
                    symbols[CERTIFICATE_CALLBACK],
                    fieldOffset,
                    arch as loading.Arch,
                    RUNTIME_SCAN_BYTES,
                    MIN_FIELD_PATTERN_BYTES
                );
                console.log(`Generated ${CURRENT_CERT_FIELD} (+0x${fieldOffset.toString(16)}) signature:`, fieldSignature);

                signatures[target][CURRENT_CERT_FIELD] ||= {
                    anchor: CERTIFICATE_CALLBACK,
                    anchorMode: 'within',
                    signatures: []
                };
                if (!signatures[target][CURRENT_CERT_FIELD].signatures.includes(fieldSignature)) {
                    signatures[target][CURRENT_CERT_FIELD].signatures.push(fieldSignature);
                }
            }

        } catch (e) {
            console.error('Error during analysis:', e);
            throw e;
        } finally {
            await r2.quit();
        }
    }
}

console.log('\n\nGenerated signatures, before merging:');
console.log(JSON.stringify(signatures, null, 2));

// Signatures generated from different builds usually differ in only a handful of nibbles,
// so we try to combine them. Fewer signatures means fewer scans of the whole module at
// runtime, and a merged signature covers builds we've never seen, provided it stays
// specific enough to still match exactly once everywhere.
for (const [target, libPaths] of Object.entries(bins)) {
    const [platform] = target.split('/');

    // Only the unanchored searches scan the whole module, so they're the ones worth
    // shrinking. The anchored ones only ever scan a few bytes at each call site.
    const unanchored = Object.entries(signatures[target])
        .filter(([, info]) => !info.anchor)
        .map(([name]) => name);

    if (unanchored.length === 0) continue;

    console.log(`\n\n***\n* Merging signatures for target: ${target}\n***`);

    const executableBytes = new Map<string, string>();
    for (const libPath of libPaths) {
        const lib = await fs.readFile(libPath);
        executableBytes.set(libPath, getExecutableBytes(lib).toString('latin1'));
    }

    for (const name of unanchored) {
        const anchorOnly = ANCHOR_ONLY_SYMBOLS.includes(name);

        // Scanning whole libraries is slow and we re-test the same patterns constantly as
        // we try combinations, so results are memoised per pattern & library.
        const matchCache = new Map<string, number[]>();
        const matchesFor = (libPath: string, pattern: string) => {
            const cacheKey = `${libPath} ${pattern}`;
            let matches = matchCache.get(cacheKey);
            if (matches === undefined) {
                matches = analysis.findPatternMatchesInBuffer(
                    executableBytes.get(libPath)!,
                    analysis.compilePattern(pattern)
                );
                matchCache.set(cacheKey, matches);
            }
            return matches;
        };

        // A candidate set is only good if every library still resolves exactly as the Frida
        // script requires, so this applies the same rules the script itself does.
        const isValid = (candidates: string[]) => libPaths.every((libPath) => {
            const found = candidates.flatMap((pattern) =>
                matchesFor(libPath, pattern).map((offset) => ({
                    offset,
                    length: patternByteLength(pattern)
                }))
            );

            if (found.length === 0) return false;
            if (!anchorOnly) return found.length === 1;

            // Anchors tolerate multiple matches, but only where they all overlap the first,
            // which proves they cover the same code rather than separate sites.
            found.sort((a, b) => a.offset - b.offset);
            const firstMatchEnd = found[0].offset + found[0].length;
            return found.every((match) => match.offset < firstMatchEnd);
        });

        let current = signatures[target][name].signatures;
        const originalCount = current.length;

        let merging = true;
        while (merging && current.length > 1) {
            merging = false;

            outer: for (let i = 0; i < current.length; i++) {
                for (let j = i + 1; j < current.length; j++) {
                    const merged = analysis.mergePatterns(current[i], current[j]);
                    if (!merged) continue;

                    const candidates = current
                        .filter((_, index) => index !== i && index !== j)
                        .concat(merged);

                    if (isValid(candidates)) {
                        console.log(`Merged 2 signatures for ${name}:\n  ${current[i]}\n  ${current[j]}\n  => ${merged}`);
                        current = candidates;
                        merging = true;
                        break outer;
                    }
                }
            }
        }

        signatures[target][name].signatures = current;
        console.log(`${platform} ${name}: ${originalCount} -> ${current.length} signatures`);
    }
}

console.log('\n\nMerged signatures to test:');
console.log(JSON.stringify(signatures, null, 2));

for (const [target, libPaths] of Object.entries(bins)) {
    const targetSignatures = Object.values(signatures[target]).map(s => Array.from(s.signatures)).flat();
    console.log(`\n\n***\n* Testing ${targetSignatures.length} signatures against ${libPaths.length} binaries for target: ${target}\n***`);

    for (const libPath of libPaths) {
        console.log(`---\nTesting ${libPath}`);
        let r2;
        try {
            console.log('Loading binary');
            r2 = await analysis.loadBin(libPath);

            console.log('Binary loaded. Testing signatures...');
            for (const [name, { anchor, anchorMode, signatures: methodSigs }] of Object.entries(signatures[target])) {
                if (libPaths.length > 2 && methodSigs.length > libPaths.length / 2) {
                    // If the signatures are too unique, it's very likely that they'll break with every new release.
                    throw new Error(`Signature for ${name} is too strict - ${methodSigs.length} sigs for ${libPaths.length} targets`);
                }

                console.log(`Testing signature for ${name}...`);
                if (anchorMode === 'within') {
                    // This isn't a function to call, but an instruction inside the anchor,
                    // so we check that exactly one signature matches within the region the
                    // Frida script will scan - regardless of which anchor variant matched.
                    const anchorEntry = signatures[target][anchor!];
                    if (!anchorEntry?.signatures) {
                        throw new Error(`Missing anchor signature for anchor ${anchor}`);
                    }

                    let checkedAnchors = 0;

                    for (const anchorSig of anchorEntry.signatures) {
                        const anchorAddresses = await analysis.findPatternAddresses(r2, anchorSig);
                        if (anchorAddresses.length === 0) continue;

                        const scanWindow = await analysis.readBytes(
                            r2, Math.min(...anchorAddresses), RUNTIME_SCAN_BYTES
                        );
                        const matches = methodSigs.reduce(
                            (total, signature) => total + analysis.countPatternMatchesIn(scanWindow, signature),
                            0
                        );

                        if (matches !== 1) {
                            throw new Error(`${matches} signatures for ${name} matched within anchor ${anchor} in ${libPath} - expected exactly one`);
                        }
                        checkedAnchors++;
                    }

                    if (checkedAnchors === 0) {
                        throw new Error(`No anchor signatures for ${anchor} matched in ${libPath}, so ${name} could not be checked`);
                    }
                    console.log(`Signature for ${name} matched uniquely within anchor ${anchor} in ${libPath}`);
                } else if (anchor) {
                    const anchorEntry = signatures[target][anchor];
                    if (!anchorEntry || !anchorEntry.signatures) {
                        throw new Error(`Missing anchor signature for anchor ${anchor}`);
                    }

                    // Different anchor & signature variants can each resolve the same
                    // function, so we compare the addresses they resolve to, rather than
                    // counting how many combinations matched.
                    const resolvedAddresses: number[] = [];

                    for (let anchorSig of anchorEntry.signatures) {
                        for (const signature of methodSigs) {
                            const addresses = await analysis.findSignatureWithinAnchor(r2, anchorSig, signature);
                            console.log(`Testing ${signature} anchored by ${anchorSig}: ${addresses.length} matches`);

                            if (addresses.length > 1) {
                                throw new Error(`Signature ${signature} for ${name} matched ${addresses.length} times in ${libPath} (anchored) - too broad`);
                            }
                            if (addresses.length === 1) {
                                resolvedAddresses.push(addresses[0]);
                                console.log(`Signature for ${name} matched at a call site in anchor ${anchor} in ${libPath}`);
                            }
                        }
                    }
                    if (resolvedAddresses.length === 0) {
                        throw new Error(`No signatures for ${name} matched any call site in anchor ${anchor} in ${libPath}`);
                    }

                    // Every anchor & signature combination has to agree on the address, since
                    // the runtime takes whichever it finds first.
                    if (new Set(resolvedAddresses).size !== 1) {
                        throw new Error(`Signatures for ${name} resolved to ${new Set(resolvedAddresses).size} different addresses in ${libPath} (anchored)`);
                    }
                } else {
                    const signatureMatchPromises = Array.from(methodSigs).map(async (signature) => {
                        const addresses = await analysis.findPatternAddresses(r2, signature);
                        const matchCount = addresses.length;

                        if (matchCount > 1 && methodSigs.length === 1 && !signature.includes('?')) {
                            // If there's only one signature and it's exact, it's OK if it matches elsewhere as well
                            return { name, signature, matchCount, addresses };
                        }

                        if (matchCount > 1) {
                            throw new Error(`Signature ${signature} for ${name} matched ${matchCount} times in ${libPath} - it's too broad within a single lib`);
                        }
                        return matchCount === 1
                            ? { name, signature, matchCount, addresses }
                            : undefined;
                    });

                    const signatureMatches = (await Promise.all(signatureMatchPromises)).filter(Boolean);

                    if (signatureMatches.length === 0) {
                        throw new Error(`No signatures for ${name} matched in ${libPath} - something is very wrong`);
                    }

                    const matches = signatureMatches
                        .flatMap(m => m!.addresses.map(address => ({ address, signature: m!.signature })))
                        .sort((a, b) => a.address - b.address);

                    if (ANCHOR_ONLY_SYMBOLS.includes(name)) {
                        // A signature from a build with a shorter prologue also matches part-way
                        // into the same function in a build with a longer one. We only accept
                        // that where the later match falls inside the first match, proving it's
                        // the same code rather than a second, unrelated site.
                        const firstMatchEnd = matches[0].address + patternByteLength(matches[0].signature);
                        if (!matches.every(m => m.address < firstMatchEnd)) {
                            console.log(matches);
                            throw new Error(`Signatures for ${name} matched ${matches.length} separate sites in ${libPath} - too broad`);
                        }
                    } else if (matches.length !== 1) {
                        // Anything we call or hook has to resolve to exactly one address.
                        console.log(matches);
                        throw new Error(`Signatures for ${name} matched ${matches.length} times in ${libPath} - expected exactly one`);
                    }

                    signatureMatches.forEach(result => {
                        console.log(`Signature for ${result!.name} matched ${result!.matchCount} times in ${libPath}`);
                    });
                }
            }
        } catch (e) {
            console.error('Error during analysis:', e);
            throw e;
        } finally {
            await r2.quit();
        }
    }
}

console.log('\n\n---\nVerified signatures!\n---');
console.log(JSON.stringify(signatures, null, 2));