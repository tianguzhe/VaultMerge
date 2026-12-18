import { useMemo, useState } from "react";
import { ArrowLeft, ChevronRight, Search, X } from "lucide-react";
import type { MaskedItemDto } from "../types";
import { accountDirectory, accountKey } from "../vaultBrowser";

interface Props {
  items: MaskedItemDto[];
  query: string;
  onQuery: (value: string) => void;
  onBack: () => void;
  onSelect: (username: string) => void;
}

export function AccountDirectory({ items, query, onQuery, onBack, onSelect }: Props) {
  const [limit, setLimit] = useState(100);
  const groups = useMemo(() => accountDirectory(items), [items]);
  const term = accountKey(query);
  const results = groups.filter(group => group.key.includes(term));
  function update(value: string) {
    document.getElementById("vault-search")?.closest(".content-scroll")?.scrollTo(0, 0);
    setLimit(100);
    onQuery(value);
  }
  return (
    <>
      <div className="sticky-toolbar vault-bar directory-bar">
        <button className="btn btn-sm" onClick={onBack}><ArrowLeft size={14} />返回列表</button>
        <div className="vault-search">
          <Search size={15} />
          <input id="vault-search" className="input" autoFocus aria-label="搜索账号索引"
            placeholder="输入邮箱、手机号或用户名" value={query}
            onChange={e => update(e.target.value)}
            onKeyDown={e => {
              if (e.nativeEvent.isComposing) return;
              if (e.key === "Escape") update("");
              if (e.key === "Enter" && results.length === 1) onSelect(results[0].label);
            }} />
          {query && <button className="btn btn-icon" aria-label="清空搜索" onClick={() => update("")}><X size={14} /></button>}
        </div>
        <span aria-live="polite">{results.length} 个账号</span>
        <div className="directory-grid directory-heading">
          <span>登录账号</span><span>关联站点 ↓</span><span>条目</span><span>无 TOTP</span><span>有 Passkey</span>
        </div>
      </div>
      {results.slice(0, limit).map(group =>
        <button className="directory-grid directory-row" key={group.key} onClick={() => onSelect(group.label)}>
          <strong className="truncate" title={group.label}>{group.label}</strong>
          <b>{group.sites.size}</b><span>{group.total}</span>
          <span>{group.withoutTotp}</span><span>{group.passkeys}</span>
          <ChevronRight size={14} />
        </button>
      )}
      {!results.length && <div className="card empty-state">
        {groups.length ? "未找到匹配的账号" : "当前登录条目都没有用户名"}
      </div>}
      {results.length > limit && <button className="btn vault-more" onClick={() => setLimit(limit + 100)}>
        加载更多（{limit} / {results.length}）
      </button>}
      <p className="directory-note">按用户名归组，忽略大小写和首尾空格。每条记录按主站点去重计数，无有效网址的条目不计入站点。无 TOTP 表示库中未保存密钥。</p>
    </>
  );
}
