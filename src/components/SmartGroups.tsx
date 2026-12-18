import { useState } from "react";
import { Plus, X } from "lucide-react";
import type { SmartGroup } from "../vaultBrowser";

interface Props {
  groups: SmartGroup[];
  current: Omit<SmartGroup, "name">;
  onChange: (groups: SmartGroup[]) => void;
  onApply: (group: SmartGroup) => void;
}

export function SmartGroups({ groups, current, onChange, onApply }: Props) {
  const [name, setName] = useState("");
  const trimmed = name.trim();
  const duplicate = groups.some(group => group.name === trimmed);
  return <div className="group-editor">
    <form className="vault-tools" onSubmit={e => {
      e.preventDefault();
      if (!trimmed || duplicate) return;
      onChange([...groups, { ...current, name: trimmed }]);
      setName("");
    }}>
      <input value={name} maxLength={36} aria-label="分组名称" autoComplete="off"
        className="input input-sm" placeholder="分组名称" onChange={e => setName(e.target.value)} />
      <button className="btn btn-sm" disabled={!trimmed || duplicate}>
        <Plus size={13} />保存当前条件
      </button>
      <span>{duplicate ? "分组名已存在" : "保存账号范围、搜索、筛选与排序，仅本次会话有效"}</span>
    </form>
    {!!groups.length && <div className="vault-tools group-list">
      {groups.map(group => <div key={group.name}>
        <button title={group.name} className="truncate" onClick={() => onApply(group)}>{group.name}</button>
        <button aria-label={`移除分组 ${group.name}`} title="移除分组，保留登录条目"
          onClick={() => onChange(groups.filter(other => other.name !== group.name))}>
          <X size={12} />
        </button>
      </div>)}
    </div>}
  </div>;
}
