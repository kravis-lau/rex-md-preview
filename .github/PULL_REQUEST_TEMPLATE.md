## Summary

<!-- Briefly describe what changed and why. -->

## Checklist

- [ ] No personal paths, usernames, hostnames, LAN IPs, tokens, or real transcripts included
- [ ] User-visible UI changes keep English (`en`) as default and update `_I18N["zh-CN"]`
- [ ] `python3 -m unittest discover -s tests -v` passes (note any skipped optional Node/Lua/live-Rex tests and reason)
- [ ] `node --check -` passes on extracted `server.PAGE_JS` (or note why skipped)
- [ ] `bash -n install.sh` and `shellcheck install.sh` pass (if changed)
