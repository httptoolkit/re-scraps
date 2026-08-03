import { Readable } from 'node:stream';
import * as fs from 'node:fs/promises';
import * as unzipper from 'unzipper';
import { delay } from '@httptoolkit/util';
import { stripDebugSections } from './elf.ts';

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
        throw new Error(`Request to ${urlString} fialed with status ${response.status}: ${errorText}`);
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
    }
}

// Android dropped x86 AOT support, so there is no release engine build for it at all.
const ANDROID_ARCHS: { [mode in Mode]: readonly Arch[] } = {
    debug: ['arm64', 'arm', 'x64', 'x86'],
    release: ['arm64', 'arm', 'x64']
};

// Target types match Flutter's own artifact directory naming ('android-arm64' vs
// 'android-arm64-release') so that the local cache layout mirrors upstream, and so
// that the existing cache of debug libraries stays valid.
const typeForMode = (platform: string, mode: Mode) =>
    mode === 'release' ? `${platform}-release` : platform;

export function getFlutterTargets(
    flutterVersion: string,
    engineVersion: string,
    modes: readonly Mode[] = ['debug', 'release']
): Array<Target> {
    return modes.flatMap((mode) =>
        ANDROID_ARCHS[mode].map((arch): Target => ({
            flutterVersion,
            engineVersion,
            type: typeForMode('android', mode),
            mode,
            url: `${SYMBOLS_BASE_URL}/${engineVersion}/android-${arch}${
                mode === 'release' ? '-release' : ''
            }/symbols.zip`,
            libs: {
                [arch]: ['libflutter.so']
            }
        }))
    );
}

export async function getLibFiles(target: Target, targetArchs: Arch[]) {
    const abortController = new AbortController();

    const response = await makeRequest(target.url, {
        signal: abortController.signal
    });

    const zipStream = Readable.from(Buffer.from(await response.arrayBuffer()));

    return new Promise<{ [arch in Arch]?: Buffer }>((resolve, reject) => {
        let files: string[] = [];

        const remainingTargets = [...targetArchs];
        const result: { [arch in Arch]?: Buffer } = {};

        zipStream
            .pipe(unzipper.Parse())
            .on('entry', async (entry: unzipper.Entry) => {
                files.push(entry.path);

                const archTarget = remainingTargets.find((arch) =>
                    target.libs[arch]!.includes(entry.path)
                );

                if (archTarget) {
                    remainingTargets.splice(remainingTargets.indexOf(archTarget), 1);
                    result[archTarget] = stripDebugSections(await entry.buffer());
                } else {
                    entry.autodrain();
                }
                if (remainingTargets.length === 0) {
                    resolve(result);
                }
            })
            .on('error', reject)
            .on('finish', () => {
                if (remainingTargets.length === 0) return;

                console.log(`Could not find ${remainingTargets} in the downloaded bundle. Available files:${files.join('\n')}`);
                reject(
                    new Error(`Could not find ${remainingTargets} for ${target.flutterVersion}:${target.engineVersion} on ${target.type}`)
                );
            });
    }).finally(() => {
        // On error/success, stop streaming more body, we're done
        abortController.abort();
    });
}