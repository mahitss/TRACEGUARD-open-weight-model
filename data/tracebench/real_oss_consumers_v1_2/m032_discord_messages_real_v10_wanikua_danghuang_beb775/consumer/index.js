    }
    const config = JSON.parse(readFileSync(CONFIG_PATH, 'utf-8'));
    // 取第一个可用的 Discord account（不再硬编码 'main'）
    const accounts = config.channels?.discord?.accounts || {};
    const firstAccountKey = Object.keys(accounts)[0];
    const account = firstAccountKey ? accounts[firstAccountKey] : null;
    const token = account?.token;
    
    if (!token) {
      return res.status(400).json({ error: 'No Discord bot token configured (check channels.discord.accounts)' });
    }

    const r = await fetch(`https://discord.com/api/v10/channels/${channelId}/messages?limit=${limit}`, {
      headers: { 'Authorization': `Bot ${token}` }
    });
    
    if (r.ok) {
      const data = await r.json();
      // Map bot IDs to display names (reuse `accounts` from above)
      const botIdToName = {};
      for (const [agentId, acc] of Object.entries(accounts)) {
        if (acc.appId) botIdToName[acc.appId] = AGENT_DEPT_MAP[agentId] || acc.displayName || agentId;
      }

      const messages = data.reverse().map(msg => {
        const authorName = msg.author.bot 
          ? (botIdToName[msg.author.id] || msg.author.username)
          : msg.author.global_name || msg.author.username;
        
        // Generate color from author name
        let hash = 0;
        for (let i = 0; i < authorName.length; i++) hash = authorName.charCodeAt(i) + ((hash << 5) - hash);
        const hue = Math.abs(hash) % 360;
        
        return {
          id: msg.id,
          author: authorName,
          content: msg.content || (msg.embeds?.length ? '[嵌入内容]' : '[媒体]'),
          timestamp: new Date(msg.timestamp).toLocaleTimeString('zh-CN', { 
            timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit' 
          }),
          avatarColor: `hsl(${hue}, 60%, 45%)`
        };
      });
      
      res.json({ messages });
    } else {
      const err = await r.text();
      res.status(r.status).json({ error: err, messages: [] });
    }
  } catch (err) {
    res.status(500).json({ error: err.message, messages: [] });
  }
});

// 发送指令 — 支持 Discord 直连 + agent call + message send 三级兜底
// SEC-31: /api/command rate limiter — 每分钟最多 10 次
const _cmdRateLimit = { count: 0, resetAt: 0 };

app.post('/api/command', authMiddleware, async (req, res) => {
  // Rate limit check
  const now = Date.now();
  if (now > _cmdRateLimit.resetAt) { _cmdRateLimit.count = 0; _cmdRateLimit.resetAt = now + 60000; }
  _cmdRateLimit.count++;
  if (_cmdRateLimit.count > 10) {
    return res.status(429).json({ error: 'Rate limit exceeded (max 10/min)' });
  }

  const { channel, message, botId } = req.body;
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'Message is required and must be a string' });
  }
  // SEC-36: 限制消息长度，防止超长输入导致内存问题或命令行溢出
  if (message.length > 4000) {
    return res.status(400).json({ error: 'Message too long (max 4000 chars)' });
  }
  
  // SEC-33: 验证 botId 防止原型链污染
  const safeBotId = botId ? sanitizeAgentId(botId) : null;
  const usedBot = safeBotId || 'silijian';
  const agentId = resolveAgentId(usedBot); // 转换为实际 agent id
  
  // SEC-34: 审计日志
  console.log(`[AUDIT] /api/command botId=${usedBot} channel=${channel || 'none'} msgLen=${message.length}`);
  
  // 确定回复目标频道（下旨发到朝堂频道或指定频道）
  const targetChannel = channel && /^\d{17,20}$/.test(channel) ? channel : null;

  // 策略1（推荐）: 通过 openclaw agent 发送指令给目标 agent
  // agent 会处理消息并通过 --deliver 把结果发到 Discord 频道
  try {
    const args = [
      'agent',
      '--agent', agentId,
      '--message', message,
      '--deliver',
      '--reply-channel', 'discord',
      '--json',
      '--timeout', '120'
    ];
    // 如果有目标频道，让 agent 的回复发到那个频道
    if (targetChannel) {
      args.push('--reply-to', `channel:${targetChannel}`);
      args.push('--reply-account', agentId);
    }
    
    console.log(`[COMMAND] Executing: ${CLI_CMD} ${args.join(' ')}`);
    const { stdout } = await execFileAsync(CLI_CMD, args, { encoding: 'utf-8', timeout: 130000 });
    console.log(`[COMMAND] Agent call result: ${stdout.substring(0, 300)}`);
    
    let result = {};
    try { result = JSON.parse(stdout); } catch {}
    return res.json({ 
      success: true, 
      sentAs: usedBot, 
      method: 'agent-deliver',
      reply: result.reply?.substring?.(0, 500) || stdout.trim().substring(0, 500)
    });
  } catch (agentErr) {
    console.error(`[COMMAND] Agent deliver failed: ${agentErr.message}`);
