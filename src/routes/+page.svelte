<script>
    import { onMount } from 'svelte';

    // State yönetimi
    let secretName = '';
    let namespace = '';
    let files = [];
    let certs = [];
    let privateKey = null;
    let status = { msg: '', type: '' };
    let showResult = false;
    let k8sCommand = '';
    let finalFullChain = '';
    let orderedCerts = [];

    // Forge kütüphanesinin yüklü olup olmadığını kontrol et
    onMount(() => {
        if (typeof forge === 'undefined') {
            const script = document.createElement('script');
            script.src = "https://cdnjs.cloudflare.com/ajax/libs/forge/1.3.1/forge.min.js";
            document.head.appendChild(script);
        }
    });

    async function handleFileInput(e) {
        const uploadedFiles = Array.from(e.target.files);
        await processFiles(uploadedFiles);
    }

    async function handleDrop(e) {
        e.preventDefault();
        const droppedFiles = Array.from(e.dataTransfer.files);
        await processFiles(droppedFiles);
    }

    async function processFiles(uploadedFiles) {
        certs = [];
        privateKey = null;
        files = uploadedFiles.map(f => f.name);

        for (let file of uploadedFiles) {
            const text = await file.text();
            if (text.includes("PRIVATE KEY")) {
                privateKey = { name: file.name, content: text.trim() };
            } else if (text.includes("CERTIFICATE")) {
                const matches = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
                if (matches) {
                    matches.forEach(c => analyzeCert(c));
                }
            }
        }
        processChain();
    }

    function analyzeCert(certText) {
        try {
            const cert = forge.pki.certificateFromPem(certText);
            const subject = cert.subject.getField('CN') ? cert.subject.getField('CN').value : 'Unknown';
            const issuer = cert.issuer.getField('CN') ? cert.issuer.getField('CN').value : 'Unknown';

            let isCA = false;
            const basicConstraints = cert.getExtension('basicConstraints');
            if (basicConstraints) {
                isCA = basicConstraints.cA === true;
            }

            let type = 'intermediate';
            if (subject === issuer) {
                type = 'root';
            } else if (!isCA) {
                type = 'domain';
            }

            certs = [...certs, {
                text: certText.trim(),
                subject,
                issuer,
                type,
                modulus: cert.publicKey.n.toString(16),
                notAfter: cert.validity.notAfter
            }];
        } catch (e) {
            console.error("Cert parsing error:", e);
        }
    }

    function processChain() {
        let errors = [];
        if (!secretName) errors.push("- Missing Secret Name");
        if (!namespace) errors.push("- Missing Namespace");
        if (!privateKey) errors.push("- Missing Private Key file");

        const domainCert = certs.find(c => c.type === 'domain');
        if (!domainCert) errors.push("- Missing Domain (Leaf) Certificate");

        if (errors.length > 0) {
            showStatus("Requirements missing:\n" + errors.join('\n'), "error");
            showResult = false;
            return;
        }

        try {
            const forgeKey = forge.pki.privateKeyFromPem(privateKey.content);
            if (forgeKey.n.toString(16) !== domainCert.modulus) {
                showStatus("Error: Private Key does not match the Domain Certificate!", "error");
                showResult = false;
                return;
            }
        } catch (e) {
            showStatus("Error: Invalid Private Key format.", "error");
            showResult = false;
            return;
        }

        showStatus("Success: Validated. Chain resolved by X.509 logic.", "success");

        const inters = certs.filter(c => c.type === 'intermediate');
        const root = certs.find(c => c.type === 'root');
        orderedCerts = [domainCert, ...inters, root].filter(Boolean);

        finalFullChain = orderedCerts.map(c => c.text).join('\n');
        k8sCommand = `kubectl create secret tls ${secretName} \\\n  --cert=fullchain.pem \\\n  --key=private.key \\\n  -n ${namespace}`;
        showResult = true;
    }

    function showStatus(msg, type) {
        status = { msg, type };
    }

    function downloadFullChain() {
        const blob = new Blob([finalFullChain], {type: 'text/plain'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'fullchain.pem';
        a.click();
    }

    // Input değişimlerini izle
    $: if (secretName || namespace) processChain();
</script>

<div class="container">
    <h2>X509 SSL Chain Resolver</h2>

    <div class="config-grid">
        <div>
            <label for="secretName">Secret Name *</label>
            <input type="text" bind:value={secretName} class="input-field" placeholder="e.g. my-tls-secret">
        </div>
        <div>
            <label for="namespace">Namespace *</label>
            <input type="text" bind:value={namespace} class="input-field" placeholder="e.g. default">
        </div>
    </div>

    <div
            class="drop-zone"
            on:click={() => document.getElementById('fileInput').click()}
            on:dragover|preventDefault
            on:drop|preventDefault={handleDrop}
    >
        <strong>Drop all SSL files here (.cer, .crt, .key)</strong>
        <input type="file" id="fileInput" multiple on:change={handleFileInput} style="display: none;">
        <div id="fileList" style="margin-top: 10px;">
            {#each files as file}
                <span class="file-pill">{file}</span>
            {/each}
        </div>
    </div>

    {#if status.msg}
        <div class="status-msg {status.type}" style="display: block;">
            {status.msg}
        </div>
    {/if}

    {#if showResult}
        <div class="chain-box" style="display: block;">
            <h3>Resolved Certificate Chain</h3>
            <div id="certChainList">
                {#each orderedCerts as c}
                    <div class="cert-item">
                        <span class="cert-type">{c.type}</span>
                        <span style="font-size: 0.9em;">
              <strong>{c.subject}</strong><br>
              <small style="color:gray">Issuer: {c.issuer}</small><br>
              <small style="color:orange">Expires: {c.notAfter}</small>
            </span>
                    </div>
                {/each}
            </div>

            <div style="margin-top: 20px;">
                <strong>K8S Command:</strong>
                <pre>{k8sCommand}</pre>
            </div>
            <button class="btn" on:click={downloadFullChain}>Download fullchain.pem</button>
        </div>
    {/if}
</div>

<style>
    .container { max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 16px; box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1); font-family: 'Inter', sans-serif; color: #1e293b; }
    .config-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 25px; }
    .input-field { padding: 10px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; width: 100%; box-sizing: border-box; }
    .drop-zone { border: 2px dashed #cbd5e1; padding: 40px; text-align: center; border-radius: 12px; cursor: pointer; background: #f1f5f9; transition: all 0.2s; }
    .drop-zone:hover { border-color: #3b82f6; background: #eff6ff; }
    .file-pill { display: inline-block; background: #e2e8f0; padding: 5px 12px; border-radius: 20px; margin: 5px; font-size: 0.85em; border: 1px solid #cbd5e1; }
    .chain-box { margin-top: 25px; padding: 15px; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; }
    .cert-item { display: flex; align-items: center; padding: 10px; border-bottom: 1px solid #f1f5f9; }
    .cert-type { font-weight: bold; width: 120px; color: #3b82f6; font-size: 0.8em; text-transform: uppercase; }
    .status-msg { padding: 15px; border-radius: 8px; margin: 20px 0; font-weight: 500; white-space: pre-line; }
    .success { background: #dcfce7; color: #166534; }
    .error { background: #fee2e2; color: #991b1b; }
    pre { background: #0f172a; color: #f8fafc; padding: 20px; border-radius: 12px; overflow-x: auto; font-family: 'Fira Code', monospace; font-size: 13px; line-height: 1.5; }
    .btn { background: #2563eb; color: white; border: none; padding: 12px 24px; border-radius: 8px; cursor: pointer; font-weight: 600; width: 100%; margin-top: 15px; }
    label { display: block; margin-bottom: 8px; font-weight: 600; font-size: 14px; }
</style>