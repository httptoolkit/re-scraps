import { Readable } from 'node:stream';
import * as fs from 'node:fs/promises';
import * as unzipper from 'unzipper';
import { delay } from '@httptoolkit/util';
import { stripDebugSections } from './elf.ts';
import { isFatBinary, sliceFatBinary, readSymbolAddresses } from './macho.ts';

const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_REPO = 'flutter/flutter';
const RAW_CONTENT_BASE = 'https://raw.githubusercontent.com';


// No-auth URL:
const SYMBOLS_BASE_URL = 'https://storage.googleapis.com/flutter_infra_release/flutter';
// Auth URL: (doesn't work?)
// const SYMBOLS_BASE_URL = 'https://storage.cloud.google.com/flutter_infra_release/flutter';

// Every non-patch release, plus a few recent patch releases to check that the generated
// signatures aren't overfitted to the .0 of each series:
const SEMVER_REGEX = /^v?([234]\.\d+\.0|3\.(?:13\.9|19\.6|24\.5|29\.3|32\.5))$/;

const GITHUB_TOKEN = process.env.GITHUB_TOKEN;
if (!GITHUB_TOKEN) console.log('No GITHUB_TOKEN set')

async function makeRequest(urlString: string, options: RequestInit = {}) {
    console.log(`Making request to: ${urlString}`);

    const headers = urlString.includes(GITHUB_API_BASE) && GITHUB_TOKEN
        ? {
            ...options.headers,
            'user-agent': 'Flutter toolkit',
            'Authorization': `Bearer ${GITHUB_TOKEN}`
        }
        : options.headers || {};

    const response = await fetch(urlString, { ...options, headers });

    if (!response.ok) {
        const errorText = await response.text();
        const error: Error & { status?: number } =
            new Error(`Request to ${urlString} fialed with status ${response.status}: ${errorText}`);
        error.status = response.status;
        throw error;
    }

    return response;
}

const TAG_CACHE_PATH = './tmp/tags.json';

async function getFlutterTags(): Promise<Array<{ name: string }>> {
    const cached = await fs.readFile(TAG_CACHE_PATH, 'utf8').then(JSON.parse).catch(() => null);
    if (cached?.length) {
        console.log(`Using ${cached.length} cached tags for ${GITHUB_REPO} (delete ${TAG_CACHE_PATH} to refresh).`);
        return cached;
    }

    console.log(`Fetching all tags from ${GITHUB_REPO}...`);

    let allTags: Array<{ name: string }> = [];
    let page = 1;

    while (true) {
        const url = `${GITHUB_API_BASE}/repos/${GITHUB_REPO}/tags?per_page=100&page=${page}`;
        // Deliberately not caught: a failure part-way through would otherwise silently
        // analyze a subset of versions and report success.
        const response = await makeRequest(url);
        const tags = await response.json();
        if (tags.length === 0) break;
        allTags = allTags.concat(tags);
        page++;
    }

    console.log(`Successfully fetched a total of ${allTags.length} tags for ${GITHUB_REPO}.`);
    await fs.writeFile(TAG_CACHE_PATH, JSON.stringify(allTags));
    return allTags;
}

async function getEngineVersionForTag(tagName) {
    try {
        const engineVersionUrl = `${RAW_CONTENT_BASE}/${GITHUB_REPO}/refs/tags/${tagName}/bin/internal/engine.version`;
        const response = await makeRequest(engineVersionUrl);
        const engineVersion = (await response.text()).trim();
        if (!engineVersion) {
            throw new Error('Engine hash was empty.');
        }
        return { tagName, engineVersion };
    } catch (error) {
        // Re-throw with tagName for better context in Promise.allSettled
        error.tagName = tagName;
        throw error;
    }
}

const ENGINE_CACHE_PATH = './tmp/engine-versions.json';

export async function getFlutterLibVersions() {
    const allTags = await getFlutterTags();
    const filteredTags = allTags.filter(tag => SEMVER_REGEX.test(tag.name));
    if (filteredTags.length === 0) {
        throw new Error(`No tags matched ${SEMVER_REGEX} out of ${allTags.length} tags`);
    }
    console.log(`Found ${filteredTags.length} release tags. Fetching engine versions...`);

    const engineCache: { [tag: string]: string } = await fs.readFile(ENGINE_CACHE_PATH, 'utf8')
        .then(JSON.parse)
        .catch(() => ({}));

    const engineVersionPromises: Array<Promise<any>> = [];

    for (const tag of filteredTags) {
        if (engineCache[tag.name]) {
            engineVersionPromises.push(Promise.resolve({
                tagName: tag.name,
                engineVersion: engineCache[tag.name]
            }));
            continue;
        }

        engineVersionPromises.push(getEngineVersionForTag(tag.name).then(async (result) => {
            engineCache[result.tagName] = result.engineVersion;
            await fs.writeFile(ENGINE_CACHE_PATH, JSON.stringify(engineCache, null, 2));
            return result;
        }));
        await delay(10); // Slow ourselves down just a tiny bit
    }

    const engineVersionResults = await Promise.allSettled(engineVersionPromises);

    let error: Error | null = null;

    const engineVersions = new Map();
    engineVersionResults.forEach(result => {
        if (result.status === 'fulfilled') {
            if (result.value.engineVersion) {
                const { tagName, engineVersion } = result.value;
                if (!engineVersions.has(engineVersion)) {
                    engineVersions.set(engineVersion, []);
                }
                engineVersions.get(engineVersion).push(tagName);
            } else {
                console.log(`[!] No engine version found for tag: ${result.value.tagName}`);
                error ||= new Error(`No engine version found for tag: ${result.value.tagName}`);
            }
        } else {
            const tagName = result.reason?.tagName || 'Unknown Tag';
            console.error(`[!] ERROR fetching hash for ${tagName}: ${result.reason?.message || 'Unknown error'}`);
            error ||= result.reason;
        }
    });

    if (error) throw error;

    const uniqueEngineVersions = Array.from(engineVersions.keys());
    console.log(`Found ${uniqueEngineVersions.length} unique engine hashes.`);

    return Object.fromEntries(uniqueEngineVersions.map((version) => {
        const tags = engineVersions.get(version);
        return [tags[0], version]; // Pick one arbitrary matching tag for each version
    }));
}

export type Arch = 'x64' | 'x86' | 'arm64' | 'arm';

// Flutter ships a separate engine build per mode. Apps built with `flutter run` bundle the
// JIT 'debug' engine, while `flutter build --release` bundles the AOT 'release' engine - a
// distinct binary, built with LTO (and, on arm64, the LLVM machine outliner) so the same
// functions compile to visibly different code. Patterns must be generated for both.
export type Mode = 'debug' | 'release';

export interface Target {
    flutterVersion: string,
    engineVersion: string,
    type: string,
    mode: Mode,
    url: string,
    libs: {
        [arch in Arch]?: string[];
    },
    // Apple platforms strip the framework that ships in an app and put the symbols in a
    // separate dSYM, shipped in the same archive. Where this is set we read addresses from
    // there and the code from the binary above.
    symbolLibs?: {
        [arch in Arch]?: string[];
    },
    // Fallback archive for symbols, for versions that published the dSYM separately
    symbolUrl?: string,
    // Universal binaries have to be split before Radare2 will read them.
    sliceArch?: Arch
}

// Android dropped x86 AOT support, so there is no release engine build for it at all.
const ANDROID_ARCHS: { [mode in Mode]: readonly Arch[] } = {
    debug: ['arm64', 'arm', 'x64', 'x86'],
    release: ['arm64', 'arm', 'x64']
};

// The path to the shipped framework, and to its dSYM, both inside one archive. Since
// Flutter 3.27 the dSYM is bundled into the xcframework rather than published separately,
// so that apps can embed it for App Store validation (flutter/flutter#153215).
const IOS_BINARIES = [
    'Flutter.xcframework/ios-arm64/Flutter.framework/Flutter',
    'Flutter.xcframework/ios-arm64_armv7/Flutter.framework/Flutter',
    'Flutter.xcframework/ios-armv7_arm64/Flutter.framework/Flutter'
];
// Older releases published the dSYM as its own archive instead
const STANDALONE_DSYM_PATHS = ['Flutter.dSYM/Contents/Resources/DWARF/Flutter'];

const IOS_SYMBOLS = [
    'Flutter.xcframework/ios-arm64/dSYMs/Flutter.framework.dSYM/Contents/Resources/DWARF/Flutter',
    'Flutter.xcframework/ios-arm64_armv7/dSYMs/Flutter.framework.dSYM/Contents/Resources/DWARF/Flutter'
];

const MACOS_BINARIES = [
    'FlutterMacOS.xcframework/macos-arm64_x86_64/FlutterMacOS.framework/Versions/A/FlutterMacOS'
];
const MACOS_SYMBOLS = [
    'FlutterMacOS.xcframework/macos-arm64_x86_64/dSYMs/FlutterMacOS.framework.dSYM/Contents/Resources/DWARF/FlutterMacOS'
];

// Target types match Flutter's own artifact directory naming ('android-arm64' vs
// 'android-arm64-release') so that the local cache layout mirrors upstream, and so
// that the existing cache of debug libraries stays valid.
const typeForMode = (platform: string, mode: Mode) =>
    mode === 'release' ? `${platform}-release` : platform;

export type Platform = 'android' | 'ios' | 'macos';

export function getFlutterTargets(
    flutterVersion: string,
    engineVersion: string,
    modes: readonly Mode[] = ['debug', 'release'],
    platforms: readonly Platform[] = ['android']
): Array<Target> {
    const targets: Target[] = [];
    const base = { flutterVersion, engineVersion };

    if (platforms.includes('android')) {
        targets.push(...modes.flatMap((mode) =>
            ANDROID_ARCHS[mode].map((arch): Target => ({
                ...base,
                type: typeForMode('android', mode),
                mode,
                url: `${SYMBOLS_BASE_URL}/${engineVersion}/android-${arch}${
                    mode === 'release' ? '-release' : ''
                }/symbols.zip`,
                libs: {
                    [arch]: ['libflutter.so']
                }
            }))
        ));
    }

    // Apple platforms only ship an AOT engine for real devices, so there's no debug
    // equivalent to cover here. We ignore the simulator builds throughout.
    if (platforms.includes('ios') && modes.includes('release')) {
        targets.push({
            ...base,
            type: 'ios-release',
            mode: 'release',
            url: `${SYMBOLS_BASE_URL}/${engineVersion}/ios-release/artifacts.zip`,
            libs: { arm64: IOS_BINARIES },
            symbolLibs: { arm64: IOS_SYMBOLS },
            symbolUrl: `${SYMBOLS_BASE_URL}/${engineVersion}/ios-release/Flutter.dSYM.zip`,
            sliceArch: 'arm64'
        });
    }

    if (platforms.includes('macos') && modes.includes('release')) {
        // One universal binary covers both architectures, so we take a slice per target.
        targets.push(...(['arm64', 'x64'] as const).map((arch): Target => ({
            ...base,
            type: 'macos-release',
            mode: 'release',
            url: `${SYMBOLS_BASE_URL}/${engineVersion}/darwin-x64-release/framework.zip`,
            libs: { [arch]: MACOS_BINARIES },
            symbolLibs: { [arch]: MACOS_SYMBOLS },
            sliceArch: arch
        })));
    }

    return targets;
}

export interface LibFile {
    code: Buffer,
    // Only set for targets whose symbols live outside the shipped binary
    symbols?: { [name: string]: number }
}

/**
 * Prepares one downloaded binary for analysis: universal binaries are sliced down to the
 * architecture we want, and ELF debug sections are dropped (they're ~88% of Flutter's
 * Android libraries, and Radare2 is run with bin.dbginfo=false regardless).
 */
function prepareBinary(target: Target, raw: Buffer): Buffer {
    if (isFatBinary(raw)) {
        const sliced = sliceFatBinary(raw, target.sliceArch!);
        if (!sliced) {
            throw new Error(`No ${target.sliceArch} slice in ${target.type} binary`);
        }
        return sliced;
    }
    return target.sliceArch ? raw : stripDebugSections(raw);
}

/**
 * Streams a zip, pulling out the first entry matching each set of candidate paths. Stops as
 * soon as everything wanted has been found, so we don't download more of these very large
 * archives than we have to.
 */
function extractFromZip(url: string, wanted: Array<{ key: string, paths: string[] }>) {
    return (async () => {
        const abortController = new AbortController();

        const response = await makeRequest(url, { signal: abortController.signal });
        const zipStream = Readable.from(Buffer.from(await response.arrayBuffer()));

        return new Promise<{ found: { [key: string]: Buffer }, files: string[] }>((resolve, reject) => {
            const files: string[] = [];
            const remaining = [...wanted];
            const found: { [key: string]: Buffer } = {};

            zipStream
                .pipe(unzipper.Parse())
                .on('entry', async (entry: unzipper.Entry) => {
                    files.push(entry.path);

                    const match = remaining.find(({ paths }) => paths.includes(entry.path));
                    if (match) {
                        remaining.splice(remaining.indexOf(match), 1);
                        found[match.key] = await entry.buffer();
                    } else {
                        entry.autodrain();
                    }

                    if (remaining.length === 0) resolve({ found, files });
                })
                .on('error', reject)
                .on('finish', () => resolve({ found, files }));
        }).finally(() => {
            // On error/success, stop streaming more body, we're done
            abortController.abort();
        });
    })();
}

export async function getLibFiles(target: Target, targetArchs: Arch[], symbolNames: string[] = []) {
    const symbolArchs = targetArchs.filter((arch) => target.symbolLibs?.[arch]);

    const { found, files } = await extractFromZip(target.url, [
        ...targetArchs.map((arch) => ({ key: `code:${arch}`, paths: target.libs[arch]! })),
        ...symbolArchs.map((arch) => ({ key: `symbols:${arch}`, paths: target.symbolLibs![arch]! }))
    ]);

    // Before Flutter 3.27 the dSYM was published as its own archive rather than bundled
    // into the xcframework, so fall back to that for older versions.
    const missingSymbols = symbolArchs.filter((arch) => !found[`symbols:${arch}`]);
    if (missingSymbols.length > 0 && target.symbolUrl) {
        const fallback = await extractFromZip(target.symbolUrl, missingSymbols.map((arch) => ({
            key: `symbols:${arch}`,
            paths: STANDALONE_DSYM_PATHS
        })));
        Object.assign(found, fallback.found);
    }

    const result: { [arch in Arch]?: LibFile } = {};
    const missing: string[] = [];

    for (const arch of targetArchs) {
        const code = found[`code:${arch}`];
        if (!code) {
            missing.push(`${arch} binary`);
            continue;
        }

        result[arch] = { code: prepareBinary(target, code) };

        if (symbolArchs.includes(arch)) {
            const symbols = found[`symbols:${arch}`];
            if (!symbols) {
                missing.push(`${arch} symbols`);
                continue;
            }
            // dSYMs run to hundreds of MB of DWARF we never read, so we take just the
            // addresses we need and let the rest go.
            result[arch]!.symbols = readSymbolAddresses(prepareBinary(target, symbols), symbolNames);
        }
    }

    if (missing.length > 0) {
        console.log(`Could not find ${missing} in the downloaded bundle. Available files:${files.join('\n')}`);
        const error: Error & { missingSymbolsOnly?: boolean } = new Error(
            `Could not find ${missing} for ${target.flutterVersion}:${target.engineVersion} on ${target.type}`
        );
        // Distinguishable so callers can treat 'this build ships no symbols' as a version
        // we can't support, rather than as a download failure worth retrying.
        error.missingSymbolsOnly = missing.every((m) => m.endsWith('symbols'));
        throw error;
    }

    return result;
}






/*

Subzip logic (maybe not required?)

    let zipStream: Readable | undefined = Readable.from(Buffer.from(await response.arrayBuffer()));

    try {
        let subZips = target.subZip || [];

        while (subZips.length > 0) {
            const subZip = subZips.shift();
            zipStream = await extractZip(zipStream!, subZip!);
            if (!zipStream) {
                throw new Error(
                    `Could not find sub-zip ${subZip} in the downloaded bundle for ${target.flutterVersion}:${target.engineVersion} on ${target.type}/${target.arch}`
                );
            }
        }

        const libEntry = await extractZip(zipStream, target.libPath);
        if (!libEntry) {
            throw new Error(
                `Could not find library file at ${target.libPath} for ${target.flutterVersion}:${target.engineVersion} on ${target.type}/${target.arch}`
            );
        }
        return libEntry.buffer();
    } finally {
        // On error/success, stop streaming more body, we're done
        abortController.abort();
    }
}

function extractZip(zipStream: Readable, filename: string) {
    return new Promise<unzipper.Entry | undefined>((resolve, reject) => {
        let files: string[] = [];
        let done = false;
        zipStream
            .pipe(unzipper.Parse())
            .on('entry', async (entry: unzipper.Entry) => {
                files.push(entry.path);

                if (entry.path === filename) {
                    done = true;
                    resolve(entry);
                } else {
                    entry.autodrain();
                }
            })
            .on('error', reject)
            .on('finish', () => {
                if (done) return;
                else {
                    console.log(`Files were: ${files.join('\n')}`);
                    resolve(undefined);
                }
            });
        });
}

 */