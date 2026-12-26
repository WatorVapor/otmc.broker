const { createApp, reactive, ref, computed, watch, onMounted, onBeforeUnmount } = Vue;

const message = (antd && antd.message) || {
  success: (m) => console.log('[success]', m),
  error: (m) => console.error('[error]', m),
  warning: (m) => console.warn('[warning]', m),
  info: (m) => console.info('[info]', m),
};

// MQTT ACL 规则模板：与线上 client-space-top.ext 保持一致。
// 占位符 {{top}}/{{intermediate}}/{{leaf}} 由 Broker 按证书链的 pubKeyHash 填充。
const MQTT_ACL_OID = '1.3.6.1.4.1.99999.1.1';
const DEFAULT_MQTT_ACL_RULE = {
  version: 1,
  type: 'ceiling',
  namespace: '{{top}}',
  pub: ['{{top}}/{{intermediate}}/{{leaf}}/#'],
  sub: ['{{top}}/#'],
};
const DEFAULT_MQTT_ACL_TEXT = JSON.stringify(DEFAULT_MQTT_ACL_RULE, null, 2);

const shellQuote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
const joinCmdArgs = (parts) => parts.join(' \\\n  ');

const CERT_TYPES = {
  'space-top': {
    label: '空间1级证书 Space 1st-Level CA',
    hint: '由 Client Broker Intermediate CA（client-broker-inter）签发，自身 CA:TRUE、pathlen:2，用于签发 Space 2nd-Level CA。对应脚本第 3 节。',
    filePrefix: 'client-space-top',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Intermediate_4_Space_1st_level_Cert',
    },
    isCa: true,
    pathLen: 2,
    remote: true,
    caName: 'client-broker-inter',
    caLabel: 'Client Broker Intermediate CA',
    extDescription: 'basicConstraints=critical,CA:TRUE,pathlen:2、keyUsage=critical,keyCertSign,cRLSign、subjectKeyIdentifier=hash、1.3.6.1.4.1.99999.1.1（MQTT ACL）· -addext 命令行直写',
    useAddext: true,
    hasAcl: true,
    // 仅放可写入 CSR 的扩展；AKID 由 openssl x509 -req 签发时自动生成
    // （req -addext 中 authorityKeyIdentifier = keyid,issuer 会因无 issuer 证书而报错）。
    extLines: [
      'basicConstraints = critical, CA:TRUE, pathlen:2',
      'keyUsage = critical, keyCertSign, cRLSign',
      'subjectKeyIdentifier = hash',
    ],
    chainFiles: ['client-space-top.crt', 'client-broker-inter.crt'],
  },
  'space-inter': {
    label: '空间2级证书 Space 2nd-Level CA',
    hint: '由 Space 1st-Level CA（client-space-top）签发，自身 CA:TRUE、pathlen:0，用于签发 Client Leaf 终端证书。对应脚本第 4 节。',
    filePrefix: 'client-space-inter',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Intermediate_4_Space_2nd_level_Cert',
    },
    isCa: true,
    pathLen: 0,
    remote: false,
    caName: 'client-space-top',
    caLabel: 'Space 1st-Level CA',
    extDescription: 'basicConstraints=critical,CA:TRUE,pathlen:0、keyUsage=critical,keyCertSign,cRLSign、subjectKeyIdentifier=hash · -addext 命令行直写',
    useAddext: true,
    hasAcl: false,
    // 仅放可写入 CSR 的扩展；AKID 由 openssl x509 -req 签发时自动生成
    // （req -addext 中 authorityKeyIdentifier = keyid,issuer 会因无 issuer 证书而报错）。
    extLines: [
      'basicConstraints = critical, CA:TRUE, pathlen:0',
      'keyUsage = critical, keyCertSign, cRLSign',
      'subjectKeyIdentifier = hash',
    ],
    chainFiles: [
      'client-space-inter.crt',
      'client-space-top.crt',
      'client-broker-inter.crt',
    ],
  },
  'client-leaf': {
    label: '空间叶子证书 Client Leaf',
    hint: '由 Space 2nd-Level CA（client-space-inter）签发，用于 MQTT mTLS 客户端身份。',
    filePrefix: 'client-space-leaf',
    subjectDefaults: {
      C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
      CN: 'OTMC-Client_Leaf_4_Space_3rd_level_Cert',
    },
    isCa: false,
    pathLen: null,
    remote: false,
    caName: 'client-space-inter',
    caLabel: 'Space 2nd-Level CA',
    extDescription: 'basicConstraints=CA:FALSE、keyUsage=critical,digitalSignature、extendedKeyUsage=clientAuth · -addext 命令行直写',
    useAddext: true,
    hasAcl: false,
    // 仅放可写入 CSR 的扩展：SKID/AKID 由 openssl x509 -req 在签发时自动生成。
    extLines: [
      'basicConstraints = CA:FALSE',
      'keyUsage = critical, digitalSignature',
      'extendedKeyUsage = clientAuth',
    ],
    chainFiles: [
      'client-space-leaf.crt',
      'client-space-inter.crt',
      'client-space-top.crt',
      'client-broker-inter.crt',
    ],
  },
};

const OTMC_SIGN_ENDPOINT = 'https://otmc.example.com/api/v1/space/sign/client/space-1st-level';

const app = createApp({
  template: '#app-template',
  setup() {
    /* ===== 导航状态 ===== */
    const mqMobile = window.matchMedia('(max-width: 768px)');
    const isMobile = ref(mqMobile.matches);
    const collapsed = ref(false);
    const drawerOpen = ref(false);
    const selectedKeys = ref(['setup']);

    const toggleMenu = () => {
      if (isMobile.value) drawerOpen.value = !drawerOpen.value;
      else collapsed.value = !collapsed.value;
    };

    const onMediaChange = (e) => {
      isMobile.value = e.matches;
      if (!e.matches) drawerOpen.value = false;
    };

    onMounted(() => {
      if (mqMobile.addEventListener) mqMobile.addEventListener('change', onMediaChange);
      else if (mqMobile.addListener) mqMobile.addListener(onMediaChange);
    });

    onBeforeUnmount(() => {
      if (mqMobile.removeEventListener) mqMobile.removeEventListener('change', onMediaChange);
      else if (mqMobile.removeListener) mqMobile.removeListener(onMediaChange);
    });

    /* ===== 表单 ===== */
    const subjectFields = [
      { key: 'C',  label: 'C (Country)',           placeholder: 'JP' },
      { key: 'ST', label: 'ST (State / Province)', placeholder: 'Tokyo' },
      { key: 'L',  label: 'L (Locality)',          placeholder: '(可选)' },
      { key: 'O',  label: 'O (Organization)',      placeholder: 'Client' },
      { key: 'OU', label: 'OU (Org Unit)',         placeholder: '(可选)' },
      { key: 'CN', label: 'CN (Common Name)',      placeholder: '' },
    ];

    const typeOptions = Object.entries(CERT_TYPES).map(([value, t]) => ({
      label: t.label,
      value,
    }));

    const currentTypeKey = ref('client-leaf');
    const currentType = computed(() => CERT_TYPES[currentTypeKey.value]);

    const form = reactive({ ...CERT_TYPES['client-leaf'].subjectDefaults });

    watch(currentTypeKey, (k) => {
      Object.assign(form, CERT_TYPES[k].subjectDefaults);
    });

    const subjectString = computed(() =>
      subjectFields
        .filter((f) => form[f.key])
        .map((f) => `/${f.key}=${form[f.key]}`)
        .join('')
    );

    /* ===== MQTT ACL 规则编辑 ===== */
    const aclText = ref(DEFAULT_MQTT_ACL_TEXT);
    const aclError = ref('');
    const aclJson = ref(JSON.stringify(DEFAULT_MQTT_ACL_RULE));

    watch(aclText, (val) => {
      const trimmed = (val || '').trim();
      if (!trimmed) {
        aclError.value = 'MQTT ACL 不能为空';
        return;
      }
      try {
        const parsed = JSON.parse(trimmed);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('顶层必须是 JSON 对象');
        }
        aclError.value = '';
        aclJson.value = JSON.stringify(parsed);
      } catch (e) {
        aclError.value = `MQTT ACL JSON 解析失败：${e.message}（命令继续使用上一次有效规则）`;
      }
    });

    const resetAcl = () => {
      aclText.value = DEFAULT_MQTT_ACL_TEXT;
    };

    const aclExtLine = computed(() =>
      `${MQTT_ACL_OID} = ASN1:UTF8String:${aclJson.value}`
    );

    const extFileText = computed(() => {
      const lines = ['[ v3_req ]', ...currentType.value.extLines];
      if (currentType.value.hasAcl) {
        lines.push('# MQTT ACL 规则模板（占位符由 Broker 填充）');
        lines.push(aclExtLine.value);
      }
      return lines.join('\n');
    });

    /* ===== 产物 / 依赖 ===== */
    const outputs = computed(() => {
      const t = currentType.value;
      const list = [`${t.filePrefix}.key`, `${t.filePrefix}.csr`];
      if (!t.remote && !t.useAddext) list.push(`${t.filePrefix}.ext`);
      list.push(`${t.filePrefix}.crt`, `${t.filePrefix}-chain.pem`);
      return list;
    });

    const depends = computed(() => {
      const t = currentType.value;
      if (t.remote) return [`${t.caName}.crt（服务器侧）`, `${t.caName}.key（服务器侧）`];
      return [`${t.caName}.crt`, `${t.caName}.key`];
    });

    const prereqNote = computed(() => {
      const t = currentType.value;
      if (t.remote) {
        const aclNote = t.hasAcl
          ? `证书扩展（含 MQTT ACL 规则 ${MQTT_ACL_OID}）通过 -addext 写入 CSR，服务端签发时用 -copy_extensions copy 复制，无需 ${t.filePrefix}.ext 文件。`
          : '';
        return `Space 1st-Level CA 由 OTMC 总服务器的 client-broker-inter 私钥签发：` +
          `边缘设备只需生成私钥与 CSR，再把 CSR 提交到签发接口。` +
          aclNote +
          `签发完成后把返回的证书保存为 ${t.filePrefix}.crt，并与 ${t.caName}.crt 合并成证书链。`;
      }
      return `请先把上级 CA（${t.caName}）的证书与私钥放到同一工作目录。` +
        `签发命令会读取 ${t.caName}.crt / ${t.caName}.key，并把签发结果写入 ${t.filePrefix}.crt。`;
    });

    /* ===== 命令生成 ===== */
    const keygenCmd = computed(() => {
      const t = currentType.value;
      return [
        'openssl genpkey -algorithm EC \\',
        '  -pkeyopt ec_paramgen_curve:secp384r1 \\',
        `  -out ${t.filePrefix}.key`,
      ].join('\n');
    });

    const csrCmd = computed(() => {
      const t = currentType.value;
      const subj = subjectString.value || '/CN=otmc-client';
      const parts = [
        'openssl req -new',
        `-key ${t.filePrefix}.key`,
        '-sha384',
        `-subj "${subj}"`,
      ];
      if (t.useAddext) {
        const extLines = t.hasAcl ? [...t.extLines, aclExtLine.value] : [...t.extLines];
        extLines.forEach((ext) => {
          parts.push(`-addext ${shellQuote(ext)}`);
        });
      }
      parts.push(`-out ${t.filePrefix}.csr`);
      return joinCmdArgs(parts);
    });

    const extWriteCmd = computed(() => {
      const t = currentType.value;
      return `cat > ${t.filePrefix}.ext <<'EOF'\n${extFileText.value}\nEOF`;
    });

    const signCmd = computed(() => {
      const t = currentType.value;
      const parts = [
        'openssl x509 -req',
        `-in ${t.filePrefix}.csr`,
        `-CA ${t.caName}.crt`,
        `-CAkey ${t.caName}.key`,
        '-CAcreateserial',
        '-sha384',
        '-days 36500',
      ];
      if (t.useAddext) parts.push('-copy_extensions copy');
      parts.push(`-out ${t.filePrefix}.crt`);
      if (!t.useAddext) {
        parts.push(`-extfile ${t.filePrefix}.ext`, '-extensions v3_req');
      }
      return joinCmdArgs(parts);
    });

    const remoteSignCmd = computed(() => {
      const t = currentType.value;
      const powEndpoint = OTMC_SIGN_ENDPOINT.replace(
        /\/sign\/client\/space-1st-level$/,
        '/pow/challenge',
      );
      const lines = [
        '# Space 1st-Level CA 由 OTMC 总服务器（client-broker-inter）签发：',
      ];
      if (t.hasAcl) {
        lines.push(`# 服务端签发需使用 -copy_extensions copy 从 CSR 复制 -addext 扩展（含 MQTT ACL ${MQTT_ACL_OID}），无需 ${t.filePrefix}.ext`);
      }
      lines.push(
        '# 先获取一次性工作量证明挑战，再反复计算 SHA-256(challenge + ":" + nonce) 直到满足前导零位要求（需要 python3 与 jq）',
        `read -r POW_CHALLENGE POW_DIFFICULTY < <(curl -sS '${powEndpoint}' | jq -r '.challenge + " " + (.difficulty | tostring)')`,
        "POW_NONCE=$(python3 - \"$POW_CHALLENGE\" \"$POW_DIFFICULTY\" <<'PY'",
        'import hashlib, sys',
        'challenge, difficulty = sys.argv[1], int(sys.argv[2])',
        'nonce = 0',
        'while True:',
        '    text = str(nonce)',
        '    digest = hashlib.sha256(f"{challenge}:{text}".encode()).digest()',
        '    if int.from_bytes(digest, "big") >> (256 - difficulty) == 0:',
        '        print(text)',
        '        break',
        '    nonce += 1',
        'PY',
        ')',
        '# 把上一步生成的 CSR 内容提交到签发接口，响应中的 certificate 字段写入 .crt',
        '',
        'curl -sS -X POST \\',
        "  -H 'Content-Type: application/json' \\",
        '  -H "Authorization: Bearer $OTMC_TOKEN" \\',
        `  --data "$(jq -Rs --arg profile space-1st-level \\`,
        `    --arg challenge "$POW_CHALLENGE" --arg nonce "$POW_NONCE" \\`,
        `    '{csr: ., profile: $profile, requestedDays: 36500, keyUsage: ["keyCertSign","cRLSign"], basicConstraints: {cA: true, pathLen: 2}, pow: {challenge: $challenge, nonce: $nonce}}' \\`,
        `    ${t.filePrefix}.csr)" \\`,
        `  ${OTMC_SIGN_ENDPOINT} \\`,
        `  | jq -r '.certificate' > ${t.filePrefix}.crt`,
      );
      return lines.join('\n');
    });

    const chainCmd = computed(() => {
      const t = currentType.value;
      return `cat ${t.chainFiles.join(' ')} > ${t.filePrefix}-chain.pem`;
    });

    const verifyCmd = computed(() => {
      const t = currentType.value;
      const files = t.chainFiles;
      const leaf = files[0];
      const root = files[files.length - 1];
      const mids = files.slice(1, -1);
      const lines = [];
      if (mids.length) {
        lines.push(`cat ${mids.join(' ')} > untrusted.pem`);
        lines.push(`openssl verify -CAfile ${root} -untrusted untrusted.pem ${leaf}`);
      } else {
        lines.push(`openssl verify -CAfile ${root} ${leaf}`);
      }
      lines.push('');
      lines.push(`openssl x509 -in ${leaf} -noout -subject -issuer -serial -dates`);
      lines.push(`openssl x509 -in ${leaf} -noout -text`);
      if (t.hasAcl) {
        lines.push(`openssl x509 -in ${leaf} -noout -text | grep -A1 '${MQTT_ACL_OID}'`);
      }
      return lines.join('\n');
    });

    const steps = computed(() => {
      const t = currentType.value;
      const list = [];

      list.push({
        key: 'keygen',
        title: '生成 ECDSA P-384 私钥',
        tag: '私钥不外传',
        tagColor: 'green',
        cmd: keygenCmd.value,
        tip: '私钥使用 secp384r1 曲线，与 CA 链的签名算法一致；生成后请立即 chmod 600。',
      });

      list.push({
        key: 'csr',
        title: t.useAddext ? '生成 CSR（PKCS#10 · -addext 直写扩展）' : '生成 CSR（PKCS#10 · SHA-384）',
        tag: `${t.filePrefix}.csr`,
        tagColor: 'blue',
        cmd: csrCmd.value,
        tip: t.useAddext
          ? (t.hasAcl
              ? `证书扩展（含 MQTT ACL ${MQTT_ACL_OID}）通过 -addext 直接写在命令行，无需 ${t.filePrefix}.ext 文件；Subject 与 ACL 会随上方表单实时变化。`
              : `证书扩展通过 -addext 直接写在命令行，无需 ${t.filePrefix}.ext 文件；Subject 会随上方表单实时变化。`)
          : 'Subject 会随上方表单实时变化；CSR 只包含公钥与 Subject，不包含证书扩展。',
      });

      if (t.remote) {
        list.push({
          key: 'remote',
          title: '提交 CSR 到 OTMC 总服务器签发',
          tag: '远端签发',
          tagColor: 'orange',
          cmd: remoteSignCmd.value,
          tip: '接口需要有效的 OTMC Token 与工作量证明（PoW）；返回的 certificate 字段即由 client-broker-inter 签发的 1 级 CA 证书。',
        });
      } else {
        if (!t.useAddext) {
          list.push({
            key: 'ext',
            title: '写入证书扩展配置文件',
            tag: `${t.filePrefix}.ext`,
            tagColor: 'purple',
            cmd: extWriteCmd.value,
            tip: t.hasAcl
            ? `扩展内容：${t.extDescription}；MQTT ACL 规则：${aclExtLine.value}`
            : `扩展内容：${t.extDescription}`, 
          });
        }

        list.push({
          key: 'sign',
          title: `用上级 CA（${t.caLabel}）签发证书`,
          tag: t.caName,
          tagColor: 'red',
          cmd: signCmd.value,
          tip: (t.useAddext
            ? (t.hasAcl
                ? `使用 -copy_extensions copy 将 CSR 中的 -addext 扩展复制到证书（含 MQTT ACL ${MQTT_ACL_OID}）。`
                : `使用 -copy_extensions copy 将 CSR 中的 -addext 扩展复制到证书。`)
            : `扩展来自 ${t.filePrefix}.ext 的 [ v3_req ] 段。`
          ) + ' 签发前请确认当前目录存在 ' + `${t.caName}.crt` + ' 与 ' + `${t.caName}.key` + '。',
        });
      }

      list.push({
        key: 'chain',
        title: '合并证书链',
        tag: `${t.filePrefix}-chain.pem`,
        tagColor: 'purple',
        cmd: chainCmd.value,
        tip: '合并顺序为：Leaf → Space 2nd-Level CA → Space 1st-Level CA → Client Broker Intermediate CA。',
      });

      list.push({
        key: 'verify',
        title: '验证证书与链',
        tag: '自检',
        tagColor: 'green',
        cmd: verifyCmd.value,
        tip: t.hasAcl
          ? `重点检查 Basic Constraints、Key Usage、Extended Key Usage、AKID 与上级 SKID，以及 MQTT ACL 扩展 ${MQTT_ACL_OID} 是否存在。`
          : '重点检查 Basic Constraints、Key Usage、Extended Key Usage、AKID 与上级 SKID 是否正确。',
      });

      return list;
    });

    const fullScript = computed(() => {
      const t = currentType.value;
      const out = [];
      out.push('#!/usr/bin/env bash');
      out.push('set -euo pipefail');
      out.push('');
      out.push(`# 领头角色 OTMC Client · ${t.label}`);
      out.push(`# Subject: ${subjectString.value || '(空)'}`);
      out.push(`# 签发 CA: ${t.caName}${t.remote ? '（OTMC 总服务器）' : ''}`);
      if (t.hasAcl) {
        out.push(`# MQTT ACL 扩展: ${aclExtLine.value}`);
      }
      out.push('');
      steps.value.forEach((s, i) => {
        out.push(`# ===== 步骤 ${i + 1} · ${s.title} =====`);
        out.push(s.cmd);
        out.push('');
      });
      return out.join('\n');
    });

    /* ===== 工具 ===== */
    async function copyText(text) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        message.success('已复制到剪贴板');
      } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          document.execCommand('copy');
          message.success('已复制到剪贴板');
        } catch (err) {
          message.error('复制失败，请手动选择文本');
        }
        document.body.removeChild(ta);
      }
    }

    function downloadFile(filename, content) {
      if (!content) return;
      const blob = new Blob([content], { type: 'text/x-shellscript' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    return {
      /* 导航 */
      isMobile, collapsed, drawerOpen, selectedKeys, toggleMenu,
      /* 表单 */
      subjectFields, form, subjectString,
      typeOptions, currentTypeKey, currentType,
      aclText, aclError, aclExtLine, resetAcl,
      /* 内容 */
      outputs, depends, prereqNote, steps, fullScript,
      /* 工具 */
      copyText, downloadFile,
    };
  },
});

app.use(antd);
app.mount('#app');
