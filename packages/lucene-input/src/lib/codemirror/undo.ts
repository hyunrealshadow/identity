import { history, historyKeymap, isolateHistory } from '@identity/codemirror/commands';
import type { Extension } from '@identity/codemirror/state';
import { keymap } from '@identity/codemirror/view';

/**
 * Undo and redo owned by the editor. The browser's own undo cannot be used:
 * highlighting rewrites the DOM it recorded, so it restores the wrong text.
 */
export function luceneUndo(): Extension {
  return [history(), keymap.of(historyKeymap)];
}

/** Makes a whole-query replacement one undo step of its own. */
export const ownUndoStep = isolateHistory.of('full');
