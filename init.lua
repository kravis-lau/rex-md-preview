-- rex-md-preview: open the focused Rex block's coding-agent session in the browser
-- as responsive, live-updating rendered Markdown with horizontal-scroll tables
-- and one-tap column copy.
--
-- Usage in ~/.config/rex/init.lua:
--   require("plugins.rex-md-preview").setup({
--     key = { "ctrl+m", "ctrl+[KeyM]" },
--   })
--
-- Options:
--   key           string | string[] | false  Key(s) bound to md_preview_pane (default: false)
--   idle_timeout  number?                    Seconds of inactivity before auto-exit (default: 3600; 0 disables)
--   lang          string?                    Default UI language: "en" (default) or "zh-CN"
--   python        string                     Python 3 executable (default: "/usr/bin/python3", macOS-oriented)
--   pandoc        string?                    Optional pandoc binary path override
--   rex           string?                    Optional rex CLI binary path override
--   helper        string?                    Optional path to bin/open_preview.py

local source_path = debug.getinfo(1, "S").source:gsub("^@", "")
local root_dir = assert(source_path:match("^(.*/)"), "rex-md-preview: load init.lua from a file")

local M = {}

local function call_block(session_id, block_id, method)
  local ok, result = pcall(rex.call, "com.superlogical.terminal." .. method, {
    session_id = session_id,
    block_id = block_id,
  })
  if ok and type(result) == "table" then
    return result
  end
  local ok2, result2 = pcall(rex.call, "block.method", {
    session_id = session_id,
    block_id = block_id,
    method = method,
  })
  if ok2 and type(result2) == "table" then
    return result2
  end
  return nil
end

local function inspect_client(client_id)
  if not client_id or client_id == "" then
    return nil
  end
  local ok, res = pcall(rex.call, "client.inspect", { client_id = client_id })
  if ok and type(res) == "table" and type(res.client) == "table" then
    return res.client
  end
  return nil
end

local function server_connection_info()
  local ok, status = pcall(rex.call, "server.status")
  if not ok or type(status) ~= "table" then
    return nil, nil
  end
  local endpoint = nil
  for _, listener in ipairs(status.listeners or {}) do
    if type(listener) == "table" and type(listener.endpoint) == "string" and listener.endpoint ~= "" then
      if listener.primary then
        endpoint = listener.endpoint
        break
      end
      if not endpoint then
        endpoint = listener.endpoint
      end
    end
  end
  local pid = (type(status.pid) == "number" and status.pid > 1) and math.floor(status.pid) or nil
  return endpoint, pid
end

local function rfc3339_seconds(text)
  if type(text) ~= "string" then
    return nil
  end
  local y, mo, d, h, mi, s, frac, zone =
    text:match("^(%d%d%d%d)-(%d%d)-(%d%d)[Tt ](%d%d):(%d%d):(%d%d)(%.?%d*)(.*)$")
  if not y then
    return nil
  end
  local offset = 0
  if zone ~= "Z" and zone ~= "z" then
    local sign, zh, zm = zone:match("^([+-])(%d%d):(%d%d)$")
    if not sign then
      return nil
    end
    offset = (sign == "-" and -1 or 1) * (tonumber(zh) * 3600 + tonumber(zm) * 60)
  end
  y, mo, d = tonumber(y), tonumber(mo), tonumber(d)
  if mo <= 2 then
    y = y - 1
  end
  local era = math.floor(y / 400)
  local year = y - era * 400
  local day = math.floor((153 * (mo > 2 and mo - 3 or mo + 9) + 2) / 5) + d - 1
  local days = era * 146097 + year * 365 + math.floor(year / 4) - math.floor(year / 100) + day - 719468
  return days * 86400 + tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(s) + (tonumber("0" .. frac) or 0) - offset
end

-- Switching tabs or split panes on iPhone/iPad may leave the server's shared
-- focused_block_id pointing at another tab or a sibling split pane focused on Mac.
-- Resolve the placed terminal block most recently sized by this iOS client via
-- com.superlogical.terminal.size (desired[].client_id / updated_at).
local function ios_shown_block(ctx, deps)
  local list_blocks = (deps and deps.list_blocks) or function(session_id)
    local ok, res = pcall(rex.call, "session.list_blocks", { session_id = session_id })
    return ok and res or nil
  end
  local get_size = (deps and deps.get_size) or function(session_id, block_id)
    return call_block(session_id, block_id, "size")
  end
  local get_view = (deps and deps.get_view) or function(session_id)
    local ok, res = pcall(rex.call, "session.view", { session_id = session_id })
    return ok and res or nil
  end

  local listed = list_blocks(ctx.session_id)
  if type(listed) ~= "table" then
    return ctx.block_id
  end

  local all_panes, owned_panes, owned_set, block_win = {}, {}, {}, {}
  for _, block in ipairs(listed.blocks or {}) do
    if block.placement == "placed" and block.window_id
      and block.creator_name == "com.superlogical.terminal" and block.block_id then
      all_panes[#all_panes + 1] = block.block_id
      block_win[block.block_id] = block.window_id
      if block.owner == ctx.client_id then
        owned_panes[#owned_panes + 1] = block.block_id
        owned_set[block.block_id] = true
      end
    end
  end

  if #all_panes == 0 then
    return ctx.block_id
  end

  local desired_at = {}
  local newest_at, newest_bid, newest_owned, tied = nil, nil, false, false
  for _, bid in ipairs(all_panes) do
    local size = get_size(ctx.session_id, bid)
    local best = nil
    for _, req in ipairs(type(size) == "table" and size.desired or {}) do
      if req.client_id == ctx.client_id then
        local at = rfc3339_seconds(req.updated_at)
        if at and (not best or at > best) then
          best = at
        end
      end
    end
    desired_at[bid] = best
    if best then
      local is_owned = owned_set[bid] == true
      if not newest_at or best > newest_at then
        newest_at, newest_bid, newest_owned, tied = best, bid, is_owned, false
      elseif best == newest_at then
        if is_owned and not newest_owned then
          newest_bid, newest_owned, tied = bid, true, false
        elseif is_owned == newest_owned then
          tied = true
        end
      end
    end
  end

  local win_focused = {}
  local active_win = nil
  local view = get_view(ctx.session_id)
  if type(view) == "table" then
    active_win = view.active_window_id
    for _, w in ipairs(view.windows or {}) do
      if w.window_id and w.focused_block_id then
        win_focused[w.window_id] = w.focused_block_id
      end
    end
  end

  -- 1. If ctx.block_id is a placed terminal block that was already sized by this
  --    iOS client (or belongs to a different window than active_window_id), trust
  --    it directly. Switching back to an already-sized pane/tab (e.g. a Mac-owned
  --    pane or sibling split pane whose 52x40 entry does not refresh on switch)
  --    leaves another pane with a newer size.desired timestamp even when
  --    ctx.block_id matches active_window_id and win_focused[wid].
  if ctx.block_id and block_win[ctx.block_id] then
    local wid = block_win[ctx.block_id]
    local differs_from_active_win = active_win and wid ~= active_win
    if desired_at[ctx.block_id] or differs_from_active_win then
      return ctx.block_id
    end
  end

  -- 2. Otherwise pick the single block most recently sized by this iOS client
  --    (works for both split panes within one window AND multi-tab switches).
  if newest_bid and not tied then
    return newest_bid
  end

  -- 3. No unambiguous desired timestamp: prefer single owned block or ctx.block_id.
  if #owned_panes == 1 then
    return owned_panes[1]
  end
  if ctx.block_id and owned_set[ctx.block_id] then
    return ctx.block_id
  end
  if #owned_panes > 0 then
    if active_win then
      local active_focused = win_focused[active_win]
      if active_focused and owned_set[active_focused] then
        return active_focused
      end
    end
    local wid = block_win[owned_panes[1]]
    local focused = wid and win_focused[wid]
    if focused and owned_set[focused] then
      return focused
    end
  end
  return ctx.block_id
end

M._ios_shown_block = ios_shown_block

local function bind_keys(key_opt, action_name)
  if key_opt == false or key_opt == nil then
    return
  end
  if type(key_opt) == "string" then
    if key_opt ~= "" then
      rex.bind(key_opt, action_name)
    end
  elseif type(key_opt) == "table" then
    for _, k in ipairs(key_opt) do
      if type(k) == "string" and k ~= "" then
        rex.bind(k, action_name)
      end
    end
  end
end

function M.setup(opts)
  opts = opts or {}
  local python_bin = (type(opts.python) == "string" and opts.python ~= "") and opts.python or "/usr/bin/python3"
  local helper_script = (type(opts.helper) == "string" and opts.helper ~= "") and opts.helper or (root_dir .. "bin/open_preview.py")
  local pandoc_path = (type(opts.pandoc) == "string" and opts.pandoc ~= "") and opts.pandoc or nil
  local rex_bin = (type(opts.rex) == "string" and opts.rex ~= "") and opts.rex or nil
  local idle_timeout = (type(opts.idle_timeout) == "number" and opts.idle_timeout >= 0) and opts.idle_timeout or nil
  local lang = (type(opts.lang) == "string" and opts.lang ~= "") and opts.lang or nil

  local function run_helper(payload)
    if pandoc_path and not payload.remote_server then
      payload.pandoc = pandoc_path
    end
    if idle_timeout ~= nil then
      payload.idle_timeout = idle_timeout
    end
    if lang and not payload.lang then
      payload.lang = lang
    end
    local encoded = rex.json.encode(payload)
    local res, err = rex.exec({ python_bin, helper_script, encoded }, { timeout = 25 })
    if not res then
      error("rex-md-preview: " .. tostring(err or "exec failed"), 0)
    end
    if not res.ok then
      local msg = (res.stderr and res.stderr ~= "") and res.stderr or (res.stdout or "helper failed")
      error("rex-md-preview: " .. msg:gsub("%s+$", ""), 0)
    end
    local trimmed = (res.stdout or ""):gsub("^%s+", ""):gsub("%s+$", "")
    local ok_dec, decoded = pcall(rex.json.decode, trimmed)
    if not ok_dec or type(decoded) ~= "table" then
      error("rex-md-preview: helper returned invalid JSON", 0)
    end
    return decoded
  end

  local function open_via_helper(ctx, payload, client)
    local remote_server = (ctx and type(ctx.server) == "string" and ctx.server ~= "") and ctx.server or nil
    if remote_server then
      payload.return_url = true
      payload.remote_server = remote_server
      if ctx.client_id and ctx.client_id ~= "" then
        payload.local_client_id = ctx.client_id
      end
      if rex_bin then
        payload.rex_bin = rex_bin
      end
      local decoded = run_helper(payload)
      local url = decoded.url
      if type(url) ~= "string" or url == "" then
        error("rex-md-preview: remote helper did not return a preview URL", 0)
      end
      if decoded.opened_via ~= "rex_open" then
        error(
          "rex-md-preview: remote host '" .. remote_server .. "' did not open URL via rex_open",
          0
        )
      end
      return {
        url = url,
        mode = decoded.mode,
        agent = decoded.agent,
        sid = decoded.sid,
        opened_via = decoded.opened_via,
        remote_server = remote_server,
        block_id = payload.block_id,
        ctx_block_id = ctx and ctx.block_id or nil,
      }
    end

    if client == nil then
      client = inspect_client(ctx and ctx.client_id)
    end
    local is_app = client and client.info and client.info.kind == "app"
    local is_ios = client and client.info and client.info.platform == "ios"

    payload.return_url = true
    if is_app and not is_ios and ctx and ctx.client_id and ctx.client_id ~= "" then
      local endpoint, server_pid = server_connection_info()
      payload.open_client_id = ctx.client_id
      if endpoint then
        payload.rex_server = endpoint
      end
      if server_pid then
        payload.rex_server_pid = server_pid
      end
      if rex_bin then
        payload.rex_bin = rex_bin
      end
    end

    local decoded = run_helper(payload)
    local url = decoded.url
    if type(url) ~= "string" or url == "" then
      error("rex-md-preview: helper did not return a preview URL", 0)
    end

    local opened_via = decoded.opened_via
    if opened_via ~= "rex_open" then
      if is_app and rex.client and rex.client.queue then
        rex.client.queue("client.url.open", { url = url })
        opened_via = "client.url.open"
      else
        local open_res, open_err = rex.exec({ "/usr/bin/open", url }, { timeout = 5 })
        if not open_res or not open_res.ok then
          error("rex-md-preview: failed to open URL: " .. tostring(open_err or (open_res and open_res.stderr) or ""), 0)
        end
        opened_via = "open"
      end
    end
    return {
      url = url,
      mode = decoded.mode,
      agent = decoded.agent,
      sid = decoded.sid,
      opened_via = opened_via,
      block_id = payload.block_id,
      ctx_block_id = ctx and ctx.block_id or nil,
    }
  end

  rex.action({
    name = "md_preview_pane",
    title = "Markdown Preview",
    description = "Open the focused block's coding-agent session in the browser as responsive Markdown",
    category = "Pane",
    keywords = "markdown preview browser html table column copy session agy claude codex opencode pi",
    args = {},
    run = function(ctx)
      if not ctx.session_id or not ctx.block_id then
        return open_via_helper(ctx, { mode = "index" })
      end
      local is_remote = type(ctx.server) == "string" and ctx.server ~= ""
      local block_id = ctx.block_id
      local client = nil
      if not is_remote then
        client = inspect_client(ctx.client_id)
        local is_ios = client and client.info and client.info.platform == "ios"
        block_id = is_ios and ios_shown_block(ctx) or ctx.block_id
      end

      local proc = call_block(ctx.session_id, block_id, "process")
      local resume = call_block(ctx.session_id, block_id, "program_resume_records")
      local title_res = call_block(ctx.session_id, block_id, "title")
      local pwd_res = call_block(ctx.session_id, block_id, "pwd")
      local fg = proc and proc.foreground or nil
      return open_via_helper(ctx, {
        mode = "pane",
        session_id = ctx.session_id,
        block_id = block_id,
        process = fg and {
          pid = fg.pid,
          name = fg.name,
          argv0 = fg.argv0,
          path = fg.path,
          cwd = fg.cwd,
        } or nil,
        pwd = pwd_res and pwd_res.pwd or nil,
        title = title_res and title_res.title or nil,
        resume_records = resume and resume.records or nil,
      }, client)
    end,
  })

  bind_keys(opts.key, "md_preview_pane")
  return M
end

return M
