  const { createApp, ref, onMounted, onBeforeUnmount } = Vue;

  // 公共文案，避免重复
  const leaderBase = {
    icon: '👑',
    tagColor: 'gold',
    points: [
      '生成 Space 1st-Level CA / 2nd-Level CA 的密钥对与 CSR',
      '用上级 CA 签发下级 CA 证书，维护完整的信任链',
      '为跟随者提交的 CSR 签发终端证书（clientAuth 用途）',
      '保管根 CA 私钥，制定证书有效期与吊销策略',
    ],
    scenario:
      '首次部署 OTMC Space、需要自行掌控整条证书签发链的网络拥有者或运维方。',
    warnType: 'warning',
  };

  const followerBase = {
    icon: '🔗',
    tagColor: 'blue',
    points: [
      '生成本机终端密钥对（不可导出）与 CSR',
      '把 CSR 提交给所在 Space 的领头者 / 签发 CA',
      '导入签发得到的终端证书与中间证书链',
      '使用 mTLS 连接 MQTT Broker，仅需保管自身终端私钥',
    ],
    scenario:
      '普通 MQTT 客户端节点，或证书由上级 Space / 其他团队统一签发的场景。',
    warnType: 'info',
  };

  const app = createApp({
    template: '#app-template',
    setup() {
      /* ===== 响应式断点（仅 ≤768px 触发） ===== */
      const mqMobile = window.matchMedia('(max-width: 768px)');
      const isMobile = ref(mqMobile.matches);

      /* ===== 导航状态 ===== */
      const collapsed = ref(false);   // PC 端侧栏折叠
      const drawerOpen = ref(false);  // 移动端抽屉
      const selectedKeys = ref(['setup']); // 当前页面在 /setup 下

      const toggleMenu = () => {
        if (isMobile.value) {
          drawerOpen.value = !drawerOpen.value;
        } else {
          collapsed.value = !collapsed.value; // PC 行为与原版一致
        }
      };

      const onMediaChange = (e) => {
        isMobile.value = e.matches;
        if (!e.matches) drawerOpen.value = false;
      };

      onMounted(() => {
        if (mqMobile.addEventListener) {
          mqMobile.addEventListener('change', onMediaChange);
        } else if (mqMobile.addListener) {
          mqMobile.addListener(onMediaChange);
        }
      });

      onBeforeUnmount(() => {
        if (mqMobile.removeEventListener) {
          mqMobile.removeEventListener('change', onMediaChange);
        } else if (mqMobile.removeListener) {
          mqMobile.removeListener(onMediaChange);
        }
      });

      const groups = [
        {
          key: 'edge',
          label: '边缘设备',
          roles: [
            {
              key: 'edge-leader',
              ...leaderBase,
              title: '领头者角色 · 边缘设备',
              tag: 'Leader edge',
              href: '/setup/edge/leader/',
              buttonText: '进入领头者初始化 · 边缘设备',
              warn:
                'CA 私钥属于高价值密钥，建议在离线环境或 HSM 中生成与保管；一旦泄露，整条信任链将失效。',
              summary:
                '领头者是 OTMC Space 中信任根的建立者与维护者。它负责生成 Space 级 CA 密钥对，' +
                '逐级签发下级 CA 证书，并为加入网络的跟随者出具终端身份证书。',
            },
            {
              key: 'edge-follower',
              ...followerBase,
              title: '跟随者角色 · 边缘设备',
              tag: 'Follower edge',
              href: '/setup/edge/follower/',
              buttonText: '进入跟随者初始化 · 边缘设备',
              warn:
                '终端私钥只保存在本机存储中，建议HSM 中生成与保管；一旦泄露，整条信任链将失效。',
              summary:
                '跟随者是加入一个已经建立好的 OTMC Space 的客户端。它不持有任何 CA 私钥，' +
                '只需生成本机终端密钥对并把 CSR 提交给领头者签发，随后凭签发的证书链以 mTLS 接入 Broker。',
            },
          ],
        },
        {
          key: 'browser',
          label: '浏览器设备',
          roles: [
            {
              key: 'browser-leader',
              ...leaderBase,
              title: '领头者角色 · 浏览器',
              tag: 'Leader browser',
              href: '/setup/browser/leader/',
              buttonText: '进入领头者初始化 · 浏览器',
              warn:
                'CA 私钥属于高价值密钥，千万不要导出；一旦泄露，整条信任链将失效。私钥只保存在本机浏览器存储中，清除浏览器数据后将无法恢复，需要重新申请签发。',
              summary:
                '领头者是 OTMC Space 中信任根的建立者与维护者。它负责生成 Space 级 CA 密钥对，' +
                '逐级签发下级 CA 证书，并为加入网络的跟随者出具终端身份证书。',
            },
            {
              key: 'browser-follower',
              ...followerBase,
              title: '跟随者角色 · 浏览器',
              tag: 'Follower browser',
              href: '/setup/browser/follower/',
              buttonText: '进入跟随者初始化 · 浏览器',
              warn:
                '终端私钥只保存在本机浏览器存储中，清除浏览器数据后将无法恢复，需要重新申请签发。',
              summary:
                '跟随者是加入一个已经建立好的 OTMC Space 的客户端。它不持有任何 CA 私钥，' +
                '只需生成本机终端密钥对并把 CSR 提交给领头者签发，随后凭签发的证书链以 mTLS 接入 Broker。',
            },
          ],
        },
      ];

      return { collapsed, drawerOpen, selectedKeys, isMobile, toggleMenu, groups };
    }
  });

  app.use(antd);
  app.mount('#app');
