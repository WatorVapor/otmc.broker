const { createApp, reactive, ref, computed, onMounted, onBeforeUnmount } = Vue;

const message = (antd && antd.message) || {
  success: (m) => console.log('[success]', m),
  error: (m) => console.error('[error]', m),
  warning: (m) => console.warn('[warning]', m),
  info: (m) => console.info('[info]', m),
};

const shellQuote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
const joinCmdArgs = (parts) => parts.join(' \\\n  ');

const CERT_TYPE = {
  label: 'Client Leaf（跟随角色）',
  filePrefix: 'client-follower-leaf',
  issuerName: 'client-space-inter',
  issuerLabel: 'Space 2nd-Level CA',
  rootCA: 'client-broker-inter',
  untrusted: ['client-space-top.crt', 'client-space-inter.crt'],
  subjectDefaults: {
    C: 'JP', ST: 'Tokyo', L: '', O: 'Client', OU: '',
    CN: 'OTMC-Client_Follower_Leaf_4_Space_3rd_level_Cert',
  },
  hint: '由 Space 2nd-Level CA（client-space-inter）签发，用于 MQTT mTLS 客户端身份。边缘设备长期使用的就是这一层。',
  extDescription: 'basicConstraints=CA:FALSE、keyUsage=critical,digitalSignature、extendedKeyUsage=clientAuth · -addext 命令行直写',
  // 仅放可写入 CSR 的扩展：SKID/AKID 由 openssl x509 -req 在签发时自动生成
  // （req -addext 中 authorityKeyIdentifier = keyid,issuer 会因无 issuer 证书而报错）。
  extLines: [
    'basicConstraints = CA:FALSE',
    'keyUsage = critical, digitalSignature',
    'extendedKeyUsage = clientAuth',
  ],
  validityDays: 36500,
  outputs: [
    'client-follower-leaf.key',
    'client-follower-leaf.csr',
    'client-follower-leaf.crt',
    'client-follower-leaf-chain.pem',
  ],
  chainFiles: [
    'client-follower-leaf.crt',
    'client-space-inter.crt',
    'client-space-top.crt',
    'client-broker-inter.crt',
  ],
};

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

    const certType = CERT_TYPE;
    const form = reactive({ ...CERT_TYPE.subjectDefaults });

    const subjectString = computed(() =>
      subjectFields
        .filter((f) => form[f.key])
        .map((f) => `/${f.key}=${form[f.key]}`)
        .join('')
    );

    /* ===== 产物 / 依赖 ===== */
    const outputs = computed(() => certType.outputs);

    const depends = computed(() => [
      `${certType.issuerName}.crt`,
      `${certType.issuerName}.key`,
    ]);

    const prereqNote = computed(() => {
      return `请先把上级 CA（${certType.issuerName}，${certType.issuerLabel}）的证书与私钥放到同一工作目录。` +
        `证书扩展通过 -addext 直接写在 CSR 生成命令中，签发时用 -copy_extensions copy 复制到证书，无需 ${certType.filePrefix}.ext 文件。` +
        `签发命令会读取 ${certType.issuerName}.crt / ${certType.issuerName}.key，并把签发结果写入 ${certType.filePrefix}.crt。` +
        `更上级的 client-space-top.crt 与 client-broker-inter.crt 用于合并证书链和完整链验证。`;
    });

    /* ===== 命令生成 ===== */
    const keygenCmd = computed(() => {
      return [
        'openssl genpkey -algorithm EC \\',
        '  -pkeyopt ec_paramgen_curve:secp384r1 \\',
        `  -out ${certType.filePrefix}.key`,
        '',
        `chmod 600 ${certType.filePrefix}.key`,
      ].join('\n');
    });

    const csrCmd = computed(() => {
      const subj = subjectString.value || '/CN=otmc-follower-client';
      const parts = [
        'openssl req -new',
        `-key ${certType.filePrefix}.key`,
        '-sha384',
        `-subj "${subj}"`,
      ];
      certType.extLines.forEach((ext) => {
        parts.push(`-addext ${shellQuote(ext)}`);
      });
      parts.push(`-out ${certType.filePrefix}.csr`);
      return joinCmdArgs(parts);
    });

    const signCmd = computed(() => {
      return joinCmdArgs([
        'openssl x509 -req',
        `-in ${certType.filePrefix}.csr`,
        `-CA ${certType.issuerName}.crt`,
        `-CAkey ${certType.issuerName}.key`,
        '-CAcreateserial',
        '-sha384',
        `-days ${certType.validityDays}`,
        '-copy_extensions copy',
        `-out ${certType.filePrefix}.crt`,
      ]);
    });

    const chainCmd = computed(() => {
      return `cat ${certType.chainFiles.join(' ')} > ${certType.filePrefix}-chain.pem`;
    });

    const verifyCmd = computed(() => {
      const files = certType.chainFiles;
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
      return lines.join('\n');
    });

    const steps = computed(() => {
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
        title: '生成 CSR（PKCS#10 · -addext 直写扩展）',
        tag: `${certType.filePrefix}.csr`,
        tagColor: 'blue',
        cmd: csrCmd.value,
        tip: `证书扩展通过 -addext 直接写在命令行，无需 ${certType.filePrefix}.ext 文件；Subject 会随上方表单实时变化。`,
      });

      list.push({
        key: 'sign',
        title: `用上级 CA（${certType.issuerLabel}）签发证书`,
        tag: certType.issuerName,
        tagColor: 'red',
        cmd: signCmd.value,
        tip: `使用 -copy_extensions copy 将 CSR 中的 -addext 扩展复制到证书；SKID/AKID 由 openssl x509 -req 自动添加。` +
          ` 签发前请确认当前目录存在 ${certType.issuerName}.crt 与 ${certType.issuerName}.key。`,
      });

      list.push({
        key: 'chain',
        title: '合并证书链',
        tag: `${certType.filePrefix}-chain.pem`,
        tagColor: 'purple',
        cmd: chainCmd.value,
        tip: '合并顺序为：Client Leaf → Space 2nd-Level CA → Space 1st-Level CA → Client Broker Intermediate CA。',
      });

      list.push({
        key: 'verify',
        title: '验证证书与链',
        tag: '自检',
        tagColor: 'green',
        cmd: verifyCmd.value,
        tip: '重点检查 Basic Constraints、Key Usage、Extended Key Usage 以及 AKID 与上级 SKID 是否一致。',
      });

      return list;
    });

    const fullScript = computed(() => {
      const out = [];
      out.push('#!/usr/bin/env bash');
      out.push('set -euo pipefail');
      out.push('');
      out.push(`# 跟随角色 OTMC Client · ${certType.label}`);
      out.push(`# Subject: ${subjectString.value || '(空)'}`);
      out.push(`# 签发 CA: ${certType.issuerName}（${certType.issuerLabel}）`);
      out.push('');
      steps.value.forEach((s, i) => {
        out.push(`# ===== 步骤 ${i + 1} · ${s.title} =====`);
        out.push(s.cmd);
        out.push('');
      });
      return out.join('\n');
    });

    /* ===== 验证与检查块 ===== */
    const verifyBlocks = computed(() => {
      const quickVerify = `openssl verify -CAfile ${certType.issuerName}.crt ${certType.filePrefix}.crt`;

      const chainVerifyLines = [
        'openssl verify \\',
        `  -CAfile ${certType.rootCA}.crt \\`,
      ];
      certType.untrusted.forEach((f) => {
        chainVerifyLines.push(`  -untrusted ${f} \\`);
      });
      chainVerifyLines.push(`  ${certType.filePrefix}.crt`);
      const chainVerify = chainVerifyLines.join('\n');

      const inspect = [
        '# 查看 CSR 内容',
        `openssl req -text -noout -in ${certType.filePrefix}.csr`,
        '',
        '# 查看证书内容',
        `openssl x509 -text -noout -in ${certType.filePrefix}.crt`,
        '',
        '# 校验私钥与证书是否匹配（比对公钥哈希）',
        `openssl x509 -in ${certType.filePrefix}.crt -pubkey -noout | openssl sha256`,
        `openssl pkey -in ${certType.filePrefix}.key -pubout | openssl sha256`,
      ].join('\n');

      return [
        {
          key: 'quick',
          title: '快速验证（直接签发者）',
          tag: 'verify',
          tagColor: 'green',
          cmd: quickVerify,
          tip: `期望输出：${certType.filePrefix}.crt: OK`,
        },
        {
          key: 'chain',
          title: '完整链验证（client-broker-inter 作为信任锚）',
          tag: '完整链',
          tagColor: 'purple',
          cmd: chainVerify,
          tip: '如果 client-broker-inter 本身还有更上级，请把 -CAfile 换成真正的根证书。',
        },
        {
          key: 'inspect',
          title: '检查 CSR / 证书内容 / 公私钥匹配',
          tag: 'inspect',
          tagColor: 'blue',
          cmd: inspect,
          tip: '两行 SHA-256 输出一致，说明私钥与证书匹配。',
        },
      ];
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
      /* 表单与内容 */
      certType, subjectFields, form, subjectString,
      outputs, depends, prereqNote,
      steps, verifyBlocks, fullScript,
      /* 工具 */
      copyText, downloadFile,
    };
  },
});

app.use(antd);
app.mount('#app');
