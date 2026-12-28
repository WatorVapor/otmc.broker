import { BackendInRedis } from './backend_redis.mjs';
import { BackendOfHaproxy } from './backend_in_haproxy.mjs';
import { PubSubRedis } from './pubsub_redis.mjs';

// ============ 执行 ============
async function main() {
    try {
        const backendsInRedis = await BackendInRedis.getAllBackends();
        console.log('backendsInRedis:=<', backendsInRedis, '>');
        const currentBackends = await BackendOfHaproxy.listCurrentBackends();
        console.log('currentBackends:=<', currentBackends, '>');
        for (const [nodeId, backend] of Object.entries(backendsInRedis)) {
            if (!currentBackends.includes(nodeId)) {
                console.log(`\n[+] 发现新的 Backend: ${nodeId}，正在添加...`);
                await BackendOfHaproxy.addBackend(nodeId, backend);
                continue;
            }

            // 已存在的节点也要检查配置（地址/端口可能发生变化）。
            const upToDate = typeof BackendOfHaproxy.isBackendUpToDate === 'function'
                ? await BackendOfHaproxy.isBackendUpToDate(nodeId, backend)
                : true;
            if (!upToDate) {
                console.log(`\n[~] Backend [${nodeId}] 配置已变更，正在更新...`);
                await BackendOfHaproxy.addBackend(nodeId, backend);
            } else {
                console.log(`\n[=] Backend [${nodeId}] 已存在且配置未变更，跳过。`);
            }
        }

        // 删除 Redis 中已不存在（已下线）的节点，避免其继续作为路由候选。
        for (const nodeId of currentBackends) {
            if (!Object.prototype.hasOwnProperty.call(backendsInRedis, nodeId)) {
                console.log(`\n[-] Backend [${nodeId}] 已下线，正在删除...`);
                await BackendOfHaproxy.deleteBackend(nodeId);
            }
        }
        console.log('\n✅ Backend 同步完成。');
    } catch (err) {
        console.error('同步过程中发生错误:', err.message);
        process.exit(1);
    }
}

main();


PubSubRedis.registerBrokerUpdates(async (message) => {
    console.log('dynamic-backend: Redis PubSub message received for broker updates:', message);
    await main();
});

