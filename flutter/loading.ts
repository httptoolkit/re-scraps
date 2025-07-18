import { Readable } from 'node:stream';
import * as unzipper from 'unzipper';
import { delay } from '@httptoolkit/util';

const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_REPO = 'flutter/flutter';
const RAW_CONTENT_BASE = 'https://raw.githubusercontent.com';


// No-auth URL:
const SYMBOLS_BASE_URL = 'https://storage.googleapis.com/flutter_infra_release/flutter';
// Auth URL: (doesn't work?)
// const SYMBOLS_BASE_URL = 'https://storage.cloud.google.com/flutter_infra_release/flutter';

const SEMVER_REGEX = /^v?([234]\.\d+\.0)$/;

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

async function getFlutterTags(): Promise<Array<{ name: string }>> {
    console.log(`Fetching all tags from ${GITHUB_REPO}...`);

    let allTags = [];
    let page = 1;
    let hasNextPage = true;

    while (hasNextPage) {
        const url = `${GITHUB_API_BASE}/repos/${GITHUB_REPO}/tags?per_page=100&page=${page}`;
        try {
            const response = await makeRequest(url);
            const tags = await response.json();
            if (tags.length > 0) {
                allTags = allTags.concat(tags);
                page++;
            } else {
                hasNextPage = false;
            }
        } catch (error) {
            console.error(`Error fetching tags on page ${page}:`, error.message);
            hasNextPage = false; // Stop on error
        }
    }

    console.log(`Successfully fetched a total of ${allTags.length} tags for ${GITHUB_REPO}.`);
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

export async function getFlutterLibVersions() {
    const allTags = await getFlutterTags();
    const filteredTags = allTags.filter(tag => SEMVER_REGEX.test(tag.name));
    console.log(`Found ${filteredTags.length} release tags. Fetching engine versions...`);

    const engineVersionPromises: Array<Promise<any>> = [];

    for (const tag of filteredTags) {
        engineVersionPromises.push(getEngineVersionForTag(tag.name));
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

interface Target {
    flutterVersion: string,
    engineVersion: string,
    type: string,
    url: string,
    libs: {
        [arch in Arch]?: string[];
    }
}

export function getFlutterTargets(flutterVersion: string, engineVersion: string): Array<Target> {
    return [
        ...([
            'x64',
            'x86',
            'arm64',
            'arm'
        ] as const).map((arch: Arch) => ({
            flutterVersion,
            engineVersion,
            type: 'android',
            url: `${SYMBOLS_BASE_URL}/${engineVersion}/android-${arch}/symbols.zip`,
            subzip: 'Flutter.framework.zip',
            libs: {
                [arch]: ['libflutter.so']
            }
        }))
    ];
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

                let matched = false;
                for (const archTarget of remainingTargets) {
                    const paths = target.libs[archTarget]!;
                    if (paths.includes(entry.path)) {
                        remainingTargets.splice(remainingTargets.indexOf(archTarget), 1);
                        result[archTarget] = await entry.buffer();
                        matched = true;
                    }
                    break;
                }

                if (!matched) entry.autodrain();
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