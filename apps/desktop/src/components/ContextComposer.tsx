import type { ComposerContext, NoticeSetter, T } from "../WorkspaceContext";
import { AiChatComposer } from "../AiChatComposer";
export function ContextComposer({
  context,
  projectId,
  t,
  setNotice,
}: {
  context: ComposerContext | null;
  projectId: string | null;
  t: T;
  setNotice: NoticeSetter;
}) {
  return (
    <AiChatComposer
      context={projectId ? (context?.label ?? null) : null}
      projectId={projectId}
      t={t}
      setNotice={setNotice}
    />
  );
}
