import * as fs from 'fs/promises';
import * as loading from './loading.ts';
import * as analysis from './analysis.ts';

const libVersions = await loading.getFlutterLibVersions();
console.log('Found Flutter library versions:', libVersions);

await fs.mkdir('./tmp').catch((e) => {
    if (e.code !== 'EEXIST') throw e;
});

const exists = (path: string) => fs.access(path).then(() => true).catch(() => false);

const bins: { [target: string]: Array<string> } = {};

await Promise.all(
    Object.entries(libVersions)
    .slice(0, 3)
    .map(async ([flutterVersion, engineVersion]: any) => {
        const allTargets = loading.getFlutterTargets(flutterVersion, engineVersion);

        await Promise.all(allTargets.map(async (target) => {
            const filePath = `./tmp/${flutterVersion}/${target.type}/${target.arch}`;
            await fs.mkdir(filePath, { recursive: true });

            const libPath = `${filePath}/lib.bin`;
            if (await exists(libPath)) {
                console.log(`Using cached version of ${libPath}`);
            } else {
                console.log(`Downloading Flutter library for version: ${flutterVersion}, target: ${target.type}/${target.arch}`);
                const libFile = await loading.getLibFile(target);
                await fs.writeFile(libPath, libFile);
                console.log('Flutter library downloaded for version:', flutterVersion, 'target:', target.type, target.arch);
            }

            bins[`${target.type}/${target.arch}`] ||= [];
            bins[`${target.type}/${target.arch}`].push(libPath);
        }));
    })
);

console.log(bins);

const targetHooks = [
    'dart::bin::SSLCertContext::CertificateCallback', // Anchor + target!
];


const targetUtils = [
    'X509_STORE_CTX_get_current_cert', // TODO: This is very short AND changes fairly frequently... Very hard to match ourselves.
    'i2d_X509',
    'OPENSSL_free'
]

 const targetSymbols = [
    ...targetHooks,
    ...targetUtils
];

const signatures: { [target: string]: { [method: string]: Set<string> } } = {};

for (const [target, libPaths] of Object.entries(bins)) {
    console.log(`\n\n***\n* Analyzing ${libPaths.length} binaries for target: ${target}\n***`);
    signatures[target] ||= {};

    for (const libPath of libPaths) {
        console.log(`---\nAnalyzing ${libPath}`);
        let r2;
        try {
            console.log('Loading binary');
            r2 = await analysis.loadBin(libPath);
            console.log('Binary loaded. Searching for symbols...');

            const symbols = await analysis.getSymbols(r2, targetSymbols);
            console.log('Found symbols:', symbols);

            await Promise.all(
                Object.entries(symbols).map(async ([name, symbol]) => {
                    const signature = await analysis.generateSignatureForAddress(r2, symbol);
                    console.log(`Generated signature for ${name}:`, signature);

                    const signatureMatches = await analysis.testSignature(r2, signature);
                    if (signatureMatches === 0) {
                        throw new Error(`Signature for ${name} did not match any instructions in ${libPath}.`);
                    }

                    signatures[target][name] ||= new Set<string>([]);
                    signatures[target][name].add(signature);
                })
            );
        } catch (e) {
            console.error('Error during analysis:', e);
            throw e;
        } finally {
            await r2.quit();
        }
    }
}


console.log(signatures);

for (const [target, libPaths] of Object.entries(bins)) {
    const targetSignatures = Object.values(signatures[target]).map(s => Array.from(s)).flat();
    console.log(`\n\n***\n* Testing ${targetSignatures.length} against ${libPaths.length} binaries for target: ${target}\n***`);

    // Test to ensure that a) for targetHooks, each lib path matches exactly one signature in one place
    // b) for targetUtils, each lib matches exactly one signature (but can be multiple places)

    for (const libPath of libPaths) {
        console.log(`---\nTesting ${libPath}`);
        let r2;
        try {
            console.log('Loading binary');
            r2 = await analysis.loadBin(libPath);

            console.log('Binary loaded. Testing signatures...');
            for (const [name, signatureSet] of Object.entries(signatures[target])) {
                console.log(`Testing signature for ${name}...`);

                const signatureMatchPromises = Array.from(signatureSet).map(async (signature) => {
                    const matchCount = await analysis.testSignature(r2, signature);
                    if (matchCount > 1) {
                        throw new Error(`Signature ${signature} for ${name} matched ${matchCount} times in ${libPath} - it's too broad within a single lib`);
                    }

                    return matchCount === 1
                        ? { name, signature, matchCount }
                        : undefined;
                });

                const signatureMatches = (await Promise.all(signatureMatchPromises)).filter(Boolean);

                if (signatureMatches.length > 1) {
                    console.log(signatureMatches);
                    throw new Error(`Multiple signatures for ${name} matched in ${libPath} - a signature is too broad and matches across libs`);
                } else if (signatureMatches.length === 0) {
                    throw new Error(`No signatures for ${name} matched in ${libPath} - something is very wrong`);
                }

                const results = await Promise.all(signatureMatches);
                results.forEach(result => {
                    console.log(`Signature for ${result!.name} matched ${result!.matchCount} times in ${libPath}`);
                });
            }
        } catch (e) {
            console.error('Error during analysis:', e);
            throw e;
        } finally {
            await r2.quit();
        }
    }
}

console.log('Signatures', signatures);
