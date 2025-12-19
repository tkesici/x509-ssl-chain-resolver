<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>X509 SSL Chain Resolver</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/forge/1.3.1/forge.min.js"></script>
    <style>
        body { font-family: 'Inter', sans-serif; background: #f8fafc; padding: 20px; color: #1e293b; }
        .container { max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 16px; box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1); }
        .config-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 25px; }
        .input-field { padding: 10px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; width: 100%; box-sizing: border-box; }
        .drop-zone { border: 2px dashed #cbd5e1; padding: 40px; text-align: center; border-radius: 12px; cursor: pointer; background: #f1f5f9; transition: all 0.2s; }
        .drop-zone:hover { border-color: #3b82f6; background: #eff6ff; }
        .file-pill { display: inline-block; background: #e2e8f0; padding: 5px 12px; border-radius: 20px; margin: 5px; font-size: 0.85em; border: 1px solid #cbd5e1; }
        .chain-box { margin-top: 25px; padding: 15px; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; display: none; }
        .cert-item { display: flex; align-items: center; padding: 10px; border-bottom: 1px solid #f1f5f9; }
        .cert-type { font-weight: bold; width: 120px; color: #3b82f6; font-size: 0.8em; text-transform: uppercase; }
        .status-msg { padding: 15px; border-radius: 8px; margin: 20px 0; display: none; font-weight: 500; white-space: pre-line; }
        .success { background: #dcfce7; color: #166534; }
        .error { background: #fee2e2; color: #991b1b; }
        pre { background: #0f172a; color: #f8fafc; padding: 20px; border-radius: 12px; overflow-x: auto; font-family: 'Fira Code', monospace; font-size: 13px; line-height: 1.5; }
        .btn { background: #2563eb; color: white; border: none; padding: 12px 24px; border-radius: 8px; cursor: pointer; font-weight: 600; width: 100%; margin-top: 15px; }
        label { display: block; margin-bottom: 8px; font-weight: 600; font-size: 14px; }
    </style>
</head>
<body>

<div class="container">
    <h2>X509 SSL Chain Resolver</h2>

    <div class="config-grid">
        <div>
            <label>Secret Name *</label>
            <input type="text" id="secretName" class="input-field" placeholder="e.g. my-tls-secret">
        </div>
        <div>
            <label>Namespace *</label>
            <input type="text" id="namespace" class="input-field" placeholder="e.g. default">
        </div>
    </div>

    <div class="drop-zone" id="dropZone">
        <strong>Drop all SSL files here (.cer, .crt, .key)</strong>
        <input type="file" id="fileInput" multiple style="display: none;">
        <div id="fileList" style="margin-top: 10px;"></div>
    </div>

    <div id="statusMsg" class="status-msg"></div>

    <div id="chainResult" class="chain-box">
        <h3>Resolved Certificate Chain</h3>
        <div id="certChainList"></div>

        <div style="margin-top: 20px;">
            <strong>K8S Command:</strong>
            <pre id="k8sCmd"></pre>
        </div>
        <button class="btn" onclick="downloadFullChain()">Download fullchain.pem</button>
    </div>
</div>

<script>
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const secretInput = document.getElementById('secretName');
    const namespaceInput = document.getElementById('namespace');
    const certChainList = document.getElementById('certChainList');

    let certs = [];
    let privateKey = null;

    dropZone.onclick = () => fileInput.click();
    fileInput.onchange = (e) => handleFiles(e.target.files);
    secretInput.oninput = () => processChain();
    namespaceInput.oninput = () => processChain();

    async function handleFiles(files) {
        certs = [];
        privateKey = null;
        document.getElementById('fileList').innerHTML = '';

        for (let file of files) {
            const text = await file.text();
            const pill = document.createElement('span');
            pill.className = 'file-pill';
            pill.innerText = file.name;
            document.getElementById('fileList').appendChild(pill);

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

            certs.push({
                text: certText.trim(),
                subject,
                issuer,
                type,
                modulus: cert.publicKey.n.toString(16),
                notAfter: cert.validity.notAfter
            });
        } catch (e) {}
    }

    function processChain() {
        const sName = secretInput.value.trim();
        const ns = namespaceInput.value.trim();
        let errors = [];

        if (!sName) errors.push("- Missing Secret Name");
        if (!ns) errors.push("- Missing Namespace");
        if (!privateKey) errors.push("- Missing Private Key file");

        const domainCert = certs.find(c => c.type === 'domain');
        if (!domainCert) errors.push("- Missing Domain (Leaf) Certificate");

        if (errors.length > 0) {
            showStatus("Requirements missing:\n" + errors.join('\n'), "error");
            document.getElementById('chainResult').style.display = 'none';
            return;
        }

        try {
            const forgeKey = forge.pki.privateKeyFromPem(privateKey.content);
            if (forgeKey.n.toString(16) !== domainCert.modulus) {
                showStatus("Error: Private Key does not match the Domain Certificate!", "error");
                document.getElementById('chainResult').style.display = 'none';
                return;
            }
        } catch (e) {
            showStatus("Error: Invalid Private Key format.", "error");
            document.getElementById('chainResult').style.display = 'none';
            return;
        }

        showStatus("Success: Validated. Chain resolved by X.509 logic.", "success");
        renderUI(domainCert, certs.filter(c => c.type === 'intermediate'), certs.find(c => c.type === 'root'), sName, ns);
    }

    function renderUI(domain, inters, root, sName, ns) {
        certChainList.innerHTML = '';
        const ordered = [domain, ...inters, root].filter(Boolean);

        ordered.forEach(c => {
            certChainList.innerHTML += `
                <div class="cert-item">
                    <span class="cert-type">${c.type}</span>
                    <span style="font-size: 0.9em;">
                        <strong>${c.subject}</strong><br>
                        <small style="color:gray">Issuer: ${c.issuer}</small><br>
                        <small style="color:orange">Expires: ${c.notAfter}</small>
                    </span>
                </div>`;
        });

        const fullChainText = ordered.map(c => c.text).join('\n');
        window.finalFullChain = fullChainText;

        document.getElementById('k8sCmd').innerText = `kubectl create secret tls ${sName} \\
  --cert=fullchain.pem \\
  --key=private.key \\
  -n ${ns}`;

        document.getElementById('chainResult').style.display = 'block';
    }

    function showStatus(msg, type) {
        const s = document.getElementById('statusMsg');
        s.innerText = msg;
        s.className = `status-msg ${type}`;
        s.style.display = 'block';
    }

    function downloadFullChain() {
        const blob = new Blob([window.finalFullChain], {type: 'text/plain'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'fullchain.pem';
        a.click();
    }
</script>
</body>
</html>
