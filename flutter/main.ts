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
    .map(async ([flutterVersion, engineVersion]: any) => {
        const allTargets = loading.getFlutterTargets(flutterVersion, engineVersion);

        await Promise.all(allTargets.map(async (target) => {
            let missingArchTargets: loading.Arch[] = [];
            for (const arch of Object.keys(target.libs)) {
                bins[`${target.type}/${arch}`] ||= [];

                const filePath = `./tmp/${flutterVersion}/${target.type}/${arch}`;
                await fs.mkdir(filePath, { recursive: true });

                const libPath = `${filePath}/lib.bin`;
                if (await exists(libPath)) {
                    console.log(`Using cached version of ${libPath}`);
                    bins[`${target.type}/${arch}`].push(libPath);
                } else {
                    missingArchTargets.push(arch as loading.Arch);
                }
            }

            if (missingArchTargets.length > 0) {
                const libFiles = await loading.getLibFiles(target, missingArchTargets);
                for (const [arch, libFile] of Object.entries(libFiles)) {
                    const filePath = `./tmp/${flutterVersion}/${target.type}/${arch}`;
                    const libPath = `${filePath}/lib.bin`;
                    await fs.writeFile(libPath, libFile);
                    bins[`${target.type}/${arch}`].push(libPath);
                    console.log(`Flutter library downloaded for version: ${flutterVersion}, target: ${target.type}/${arch}`);
                }
            }
        }));
    })
);

console.log(bins);

type TargetSymbol = { name: string; anchor?: string };

const targetSymbols: TargetSymbol[] = [
    { name: 'dart::bin::SSLCertContext::CertificateCallback' },
    { name: 'X509_STORE_CTX_get_current_cert', anchor: 'dart::bin::SSLCertContext::CertificateCallback' },
    { name: 'bssl::x509_to_buffer' },
    { name: 'i2d_X509', anchor: 'bssl::x509_to_buffer' }
];

const signatures: { [target: string]: { [method: string]: { anchor?: string, signatures: Array<string> } } } = {};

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

            const symbols = await analysis.getSymbols(r2, targetSymbols.map(s => s.name));
            console.log('Found symbols:', symbols);

            await Promise.all(
                Object.entries(symbols).map(async ([name, symbol], i) => {
                    const signature = await analysis.generateSignatureForAddress(r2, symbol, arch as loading.Arch);
                    console.log(`Generated signature for ${name}:`, signature);

                    const signatureMatches = await analysis.testSignature(r2, signature);
                    if (signatureMatches === 0) {
                        throw new Error(`Signature for ${name} did not match any instructions in ${libPath}.`);
                    }

                    signatures[target][name] ||= { signatures: [] };
                    if (targetSymbols[i]?.anchor) {
                        signatures[target][name].anchor = targetSymbols[i].anchor;
                    }

                    if (!signatures[target][name].signatures.includes(signature)) {
                        signatures[target][name].signatures.push(signature);
                    }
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

console.log('\n\nGenerated signatures to test:');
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
            for (const [name, { anchor, signatures: methodSigs }] of Object.entries(signatures[target])) {
                if (libPaths.length > 2 && methodSigs.length > libPaths.length / 2) {
                    // If the signatures are too unique, it's very likely that they'll break with every new release.
                    throw new Error(`Signature for ${name} is too strict - ${methodSigs.length} sigs for ${libPaths.length} targets`);
                }

                console.log(`Testing signature for ${name}...`);
                if (anchor) {
                    const anchorEntry = signatures[target][anchor];
                    if (!anchorEntry || !anchorEntry.signatures) {
                        throw new Error(`Missing anchor signature for anchor ${anchor}`);
                    }

                    let matchCount = 0;

                    for (let anchorSig of anchorEntry.signatures) {
                        for (const signature of methodSigs) {
                            const count = await analysis.testSignatureWithinAnchor(r2, anchorSig, signature);
                            console.log(`Testing ${signature} anchored by ${anchorSig}: ${count} matches`);

                            if (count > 1) {
                                throw new Error(`Signature ${signature} for ${name} matched ${count} times in ${libPath} (anchored) - too broad`);
                            }
                            if (count === 1) {
                                matchCount++;
                                console.log(`Signature for ${name} matched at a call site in anchor ${anchor} in ${libPath}`);
                            }
                        }
                    }
                    if (matchCount === 0) {
                        throw new Error(`No signatures for ${name} matched any call site in anchor ${anchor} in ${libPath}`);
                    }
                    if (matchCount > 1) {
                        throw new Error(`Multiple signatures for ${name} matched in ${libPath} (anchored) - too broad`);
                    }
                } else {
                    const signatureMatchPromises = Array.from(methodSigs).map(async (signature) => {
                        const matchCount = await analysis.countPatternMatches(r2, signature);

                        if (matchCount > 1 && methodSigs.length === 1 && !signature.includes('?')) {
                            // If there's only one signature and it's exact, it's OK if it matches elsewhere as well
                            return { name, signature, matchCount };
                        }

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