import type { RuleId } from '../types.js';
import { ALL_RULE_IDS } from './rules.js';

export interface LineIndex {
  lineStarts: number[];
  lines: string[];
}

export interface ImportedModule {
  specifier: string;
  index: number;
  isTypeOnly: boolean;
}

export interface ParsedServerAction {
  name: string;
  params: string;
  body: string;
  declarationIndex: number;
  bodyStartIndex: number;
  isGuardedWrapper: boolean;
}

export interface ParsedReturnStatement {
  expression: string;
  index: number;
}

export interface ParsedJsxProp {
  propName: string;
  expression: string;
  index: number;
}

export function buildLineIndex(source: string): LineIndex {
  const lines = source.split(/\r?\n/);
  const lineStarts: number[] = [0];
  for (let i = 0; i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) {
      lineStarts.push(i + 1);
    }
  }
  return { lineStarts, lines };
}

export function getLineAndColumn(
  lineIndex: LineIndex,
  offset: number,
): { line: number; column: number } {
  const { lineStarts } = lineIndex;
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    const start = lineStarts[mid] ?? 0;
    if (start <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIdx = Math.max(0, high);
  const lineStart = lineStarts[lineIdx] ?? 0;
  return {
    line: lineIdx + 1,
    column: offset - lineStart + 1,
  };
}

export function getLineSnippet(lineIndex: LineIndex, line: number): string {
  const text = lineIndex.lines[line - 1] ?? '';
  return text.trim().slice(0, 160);
}

/**
 * Replaces JS/TS comments with spaces while preserving newlines and string/template literals.
 */
export function stripCommentsPreservingLines(source: string): string {
  const out: string[] = [];
  const templateBraceDepths: number[] = [];
  let mode: 'code' | 'single' | 'double' | 'template' | 'line_comment' | 'block_comment' = 'code';

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i] ?? '';
    const next = source[i + 1] ?? '';

    if (mode === 'line_comment') {
      if (ch === '\n') {
        out.push('\n');
        mode = 'code';
      } else if (ch === '\r') {
        out.push('\r');
      } else {
        out.push(' ');
      }
      continue;
    }

    if (mode === 'block_comment') {
      if (ch === '*' && next === '/') {
        out.push(' ', ' ');
        i += 1;
        mode = 'code';
      } else if (ch === '\n' || ch === '\r') {
        out.push(ch);
      } else {
        out.push(' ');
      }
      continue;
    }

    if (mode === 'single') {
      out.push(ch);
      if (ch === '\\' && i + 1 < source.length) {
        out.push(next);
        i += 1;
      } else if (ch === "'") {
        mode = 'code';
      }
      continue;
    }

    if (mode === 'double') {
      out.push(ch);
      if (ch === '\\' && i + 1 < source.length) {
        out.push(next);
        i += 1;
      } else if (ch === '"') {
        mode = 'code';
      }
      continue;
    }

    if (mode === 'template') {
      out.push(ch);
      if (ch === '\\' && i + 1 < source.length) {
        out.push(next);
        i += 1;
      } else if (ch === '$' && next === '{') {
        out.push(next);
        i += 1;
        templateBraceDepths.push(1);
        mode = 'code';
      } else if (ch === '`') {
        mode = 'code';
      }
      continue;
    }

    // mode === 'code'
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 1;
      mode = 'line_comment';
      continue;
    }
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 1;
      mode = 'block_comment';
      continue;
    }
    if (ch === "'") {
      out.push(ch);
      mode = 'single';
      continue;
    }
    if (ch === '"') {
      out.push(ch);
      mode = 'double';
      continue;
    }
    if (ch === '`') {
      out.push(ch);
      mode = 'template';
      continue;
    }
    if (ch === '{' && templateBraceDepths.length > 0) {
      const top = templateBraceDepths[templateBraceDepths.length - 1] ?? 0;
      templateBraceDepths[templateBraceDepths.length - 1] = top + 1;
      out.push(ch);
      continue;
    }
    if (ch === '}' && templateBraceDepths.length > 0) {
      const top = (templateBraceDepths[templateBraceDepths.length - 1] ?? 1) - 1;
      out.push(ch);
      if (top === 0) {
        templateBraceDepths.pop();
        mode = 'template';
      } else {
        templateBraceDepths[templateBraceDepths.length - 1] = top;
      }
      continue;
    }

    out.push(ch);
  }

  return out.join('');
}

const VALID_RULE_IDS = new Set<string>(ALL_RULE_IDS);

function addSuppressedRule(
  suppressions: Map<number, Set<RuleId>>,
  targetLine: number,
  ruleId: RuleId,
): void {
  let set = suppressions.get(targetLine);
  if (!set) {
    set = new Set<RuleId>();
    suppressions.set(targetLine, set);
  }
  set.add(ruleId);
}

function recordCommentSuppressions(
  commentText: string,
  startLine: number,
  endLine: number,
  suppressions: Map<number, Set<RuleId>>,
): void {
  const commentLines = commentText.split(/\r?\n/);
  for (let offset = 0; offset < commentLines.length; offset += 1) {
    const lineText = commentLines[offset] ?? '';
    const directiveLine = startLine + offset;
    const directiveRe = /\brsc-guard-ignore\b([^\r\n]*)/gi;
    let match: RegExpExecArray | null;
    while ((match = directiveRe.exec(lineText)) !== null) {
      const tail = match[1] ?? '';
      const ruleListMatch = /^(?:\s*:?\s*)((?:RSC-\d{3}(?:\s*,\s*|\s+)?)+)/i.exec(tail);
      if (!ruleListMatch?.[1]) {
        continue;
      }
      const ruleTokens = ruleListMatch[1].match(/RSC-\d{3}/gi) ?? [];
      for (const rawToken of ruleTokens) {
        const normalized = rawToken.toUpperCase();
        if (!VALID_RULE_IDS.has(normalized)) {
          continue;
        }
        const ruleId = normalized as RuleId;
        addSuppressedRule(suppressions, directiveLine, ruleId);
        addSuppressedRule(suppressions, endLine, ruleId);
        addSuppressedRule(suppressions, endLine + 1, ruleId);
      }
    }
  }
}

/**
 * Extracts inline suppression directives from JS/TS comments while ignoring string literals.
 * Supports `// rsc-guard-ignore RSC-006` and `/* rsc-guard-ignore RSC-001, RSC-006 *\/`
 * suppressing matching rules on the same or immediately following line.
 */
export function extractSuppressionDirectives(source: string): Map<number, Set<RuleId>> {
  const suppressions = new Map<number, Set<RuleId>>();
  const templateBraceDepths: number[] = [];
  let mode: 'code' | 'single' | 'double' | 'template' | 'line_comment' | 'block_comment' = 'code';
  let line = 1;
  let commentStartLine = 1;
  let commentChars: string[] = [];

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i] ?? '';
    const next = source[i + 1] ?? '';

    if (mode === 'line_comment') {
      if (ch === '\n') {
        recordCommentSuppressions(commentChars.join(''), commentStartLine, line, suppressions);
        commentChars = [];
        line += 1;
        mode = 'code';
      } else {
        commentChars.push(ch);
      }
      continue;
    }

    if (mode === 'block_comment') {
      if (ch === '*' && next === '/') {
        recordCommentSuppressions(commentChars.join(''), commentStartLine, line, suppressions);
        commentChars = [];
        i += 1;
        mode = 'code';
      } else {
        if (ch === '\n') {
          line += 1;
        }
        commentChars.push(ch);
      }
      continue;
    }

    if (mode === 'single') {
      if (ch === '\\' && i + 1 < source.length) {
        if (next === '\n') line += 1;
        i += 1;
      } else if (ch === "'") {
        mode = 'code';
      } else if (ch === '\n') {
        line += 1;
      }
      continue;
    }

    if (mode === 'double') {
      if (ch === '\\' && i + 1 < source.length) {
        if (next === '\n') line += 1;
        i += 1;
      } else if (ch === '"') {
        mode = 'code';
      } else if (ch === '\n') {
        line += 1;
      }
      continue;
    }

    if (mode === 'template') {
      if (ch === '\\' && i + 1 < source.length) {
        if (next === '\n') line += 1;
        i += 1;
      } else if (ch === '$' && next === '{') {
        i += 1;
        templateBraceDepths.push(1);
        mode = 'code';
      } else if (ch === '`') {
        mode = 'code';
      } else if (ch === '\n') {
        line += 1;
      }
      continue;
    }

    if (ch === '\n') {
      line += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      commentStartLine = line;
      commentChars = [];
      i += 1;
      mode = 'line_comment';
      continue;
    }
    if (ch === '/' && next === '*') {
      commentStartLine = line;
      commentChars = [];
      i += 1;
      mode = 'block_comment';
      continue;
    }
    if (ch === "'") {
      mode = 'single';
      continue;
    }
    if (ch === '"') {
      mode = 'double';
      continue;
    }
    if (ch === '`') {
      mode = 'template';
      continue;
    }
    if (ch === '{' && templateBraceDepths.length > 0) {
      const top = templateBraceDepths[templateBraceDepths.length - 1] ?? 0;
      templateBraceDepths[templateBraceDepths.length - 1] = top + 1;
      continue;
    }
    if (ch === '}' && templateBraceDepths.length > 0) {
      const top = (templateBraceDepths[templateBraceDepths.length - 1] ?? 1) - 1;
      if (top === 0) {
        templateBraceDepths.pop();
        mode = 'template';
      } else {
        templateBraceDepths[templateBraceDepths.length - 1] = top;
      }
    }
  }

  if (mode === 'line_comment' || mode === 'block_comment') {
    recordCommentSuppressions(commentChars.join(''), commentStartLine, line, suppressions);
  }

  return suppressions;
}

export function detectModuleDirective(
  codeWithoutComments: string,
): 'use client' | 'use server' | 'none' {
  const trimmed = codeWithoutComments.replace(/^\uFEFF/, '').trimStart();
  const directiveMatch = /^(?:(['"])(use client|use server)\1\s*;?)/.exec(trimmed);
  if (!directiveMatch) {
    return 'none';
  }
  const directive = directiveMatch[2];
  return directive === 'use client' || directive === 'use server' ? directive : 'none';
}

export function extractImports(codeWithoutComments: string): ImportedModule[] {
  const results: ImportedModule[] = [];

  // Static ES imports: import ... from 'mod' OR import 'mod'
  const staticImportRe =
    /(?:^|\n)\s*import\s+(?:(type)\s+)?(?:[^;'"]*?\s+from\s+)?(['"])([^'"\n]+)\2/g;
  let match: RegExpExecArray | null;
  while ((match = staticImportRe.exec(codeWithoutComments)) !== null) {
    const specifier = match[3];
    if (specifier) {
      const tokenOffset = match[0].search(/\S/);
      results.push({
        specifier,
        index: match.index + (tokenOffset >= 0 ? tokenOffset : 0),
        isTypeOnly: Boolean(match[1]),
      });
    }
  }

  // Dynamic import('mod') or require('mod')
  const callImportRe = /\b(?:require|import)\s*\(\s*(['"])([^'"\n]+)\1\s*\)/g;
  while ((match = callImportRe.exec(codeWithoutComments)) !== null) {
    const specifier = match[2];
    if (specifier) {
      results.push({
        specifier,
        index: match.index,
        isTypeOnly: false,
      });
    }
  }

  return results;
}

function findMatchingDelimiter(
  code: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
): number {
  let depth = 0;
  let mode: 'code' | 'single' | 'double' | 'template' = 'code';

  for (let i = openIndex; i < code.length; i += 1) {
    const ch = code[i] ?? '';
    const next = code[i + 1] ?? '';

    if (mode === 'single') {
      if (ch === '\\') {
        i += 1;
      } else if (ch === "'") {
        mode = 'code';
      }
      continue;
    }
    if (mode === 'double') {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        mode = 'code';
      }
      continue;
    }
    if (mode === 'template') {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '`') {
        mode = 'code';
      }
      continue;
    }

    if (ch === "'") {
      mode = 'single';
      continue;
    }
    if (ch === '"') {
      mode = 'double';
      continue;
    }
    if (ch === '`') {
      mode = 'template';
      continue;
    }

    if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    } else if (openChar === '(' && ch === '=' && next === '>') {
      // Allow arrow inside type/expression without breaking paren depth
    }
  }
  return -1;
}

function skipWhitespace(code: string, start: number): number {
  let i = start;
  while (i < code.length && /\s/.test(code[i] ?? '')) {
    i += 1;
  }
  return i;
}

/**
 * Finds the opening `{` of a function body starting right after the parameter list `)`.
 */
function findFunctionBodyStart(code: string, afterParamsIndex: number): number {
  let i = skipWhitespace(code, afterParamsIndex);
  if (code[i] === '{') {
    return i;
  }
  if (code[i] !== ':') {
    return -1;
  }

  // Scan optional TypeScript return type annotation until function body `{`
  i += 1;
  let angleDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let mode: 'code' | 'single' | 'double' | 'template' = 'code';

  while (i < code.length) {
    const ch = code[i] ?? '';
    const next = code[i + 1] ?? '';

    if (mode === 'single') {
      if (ch === '\\') i += 1;
      else if (ch === "'") mode = 'code';
      i += 1;
      continue;
    }
    if (mode === 'double') {
      if (ch === '\\') i += 1;
      else if (ch === '"') mode = 'code';
      i += 1;
      continue;
    }
    if (mode === 'template') {
      if (ch === '\\') i += 1;
      else if (ch === '`') mode = 'code';
      i += 1;
      continue;
    }

    if (ch === "'") {
      mode = 'single';
      i += 1;
      continue;
    }
    if (ch === '"') {
      mode = 'double';
      i += 1;
      continue;
    }
    if (ch === '`') {
      mode = 'template';
      i += 1;
      continue;
    }

    if (ch === '=' && next === '>') {
      i += 2;
      continue;
    }
    if (ch === '<') angleDepth += 1;
    else if (ch === '>' && angleDepth > 0) angleDepth -= 1;
    else if (ch === '(') parenDepth += 1;
    else if (ch === ')' && parenDepth > 0) parenDepth -= 1;
    else if (ch === '[') bracketDepth += 1;
    else if (ch === ']' && bracketDepth > 0) bracketDepth -= 1;
    else if (ch === ';' && angleDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      return -1; // Overload signature without implementation
    } else if (ch === '{' && angleDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      // Distinguish inline object type `: { ok: boolean } {` from function body `{ ... }`
      const closeBrace = findMatchingDelimiter(code, i, '{', '}');
      if (closeBrace === -1) return -1;
      const afterBrace = skipWhitespace(code, closeBrace + 1);
      if (code[afterBrace] === '{' || code[afterBrace] === '|' || code[afterBrace] === '&') {
        i = afterBrace;
        if (code[i] === '{') {
          return i;
        }
        i += 1;
        continue;
      }
      return i;
    }
    i += 1;
  }

  return -1;
}

export function extractServerActions(
  codeWithoutComments: string,
  hasTopLevelUseServer: boolean,
): ParsedServerAction[] {
  const actions: ParsedServerAction[] = [];
  const seenOffsets = new Set<number>();

  // 1. Function declarations: [export [default]] [async] function [name](params) { body }
  const fnDeclRe =
    /(?:^|\n)\s*(?:(export)\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = fnDeclRe.exec(codeWithoutComments)) !== null) {
    const isExported = Boolean(match[1]);
    const name = match[2] ?? 'anonymous';
    const openParen = codeWithoutComments.indexOf('(', match.index);
    if (openParen === -1) continue;
    const closeParen = findMatchingDelimiter(codeWithoutComments, openParen, '(', ')');
    if (closeParen === -1) continue;

    const params = codeWithoutComments.slice(openParen + 1, closeParen).trim();
    const bodyStart = findFunctionBodyStart(codeWithoutComments, closeParen + 1);
    if (bodyStart === -1) continue;
    const bodyEnd = findMatchingDelimiter(codeWithoutComments, bodyStart, '{', '}');
    if (bodyEnd === -1) continue;

    const body = codeWithoutComments.slice(bodyStart + 1, bodyEnd);
    const hasInlineUseServer = /^\s*(['"])use server\1\s*;?/.test(body);

    if ((hasTopLevelUseServer && isExported) || hasInlineUseServer) {
      if (!seenOffsets.has(bodyStart)) {
        seenOffsets.add(bodyStart);
        const tokenOffset = match[0].search(/\S/);
        actions.push({
          name,
          params,
          body,
          declarationIndex: match.index + (tokenOffset >= 0 ? tokenOffset : 0),
          bodyStartIndex: bodyStart + 1,
          isGuardedWrapper: false,
        });
      }
    }
  }

  // 2. Variable arrow functions: [export] const foo = [async] (...) => { ... }
  const arrowVarRe =
    /(?:^|\n)\s*(?:(export)\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(/g;
  while ((match = arrowVarRe.exec(codeWithoutComments)) !== null) {
    const isExported = Boolean(match[1]);
    const name = match[2] ?? 'anonymous';
    const openParen = codeWithoutComments.indexOf('(', match.index);
    if (openParen === -1) continue;
    const closeParen = findMatchingDelimiter(codeWithoutComments, openParen, '(', ')');
    if (closeParen === -1) continue;

    const params = codeWithoutComments.slice(openParen + 1, closeParen).trim();
    // Locate `=>` after optional return type annotation
    let cursor = skipWhitespace(codeWithoutComments, closeParen + 1);
    if (codeWithoutComments[cursor] === ':') {
      // Skip until top-level `=>`
      let angleDepth = 0;
      let parenDepth = 0;
      let braceDepth = 0;
      cursor += 1;
      while (cursor < codeWithoutComments.length) {
        const ch = codeWithoutComments[cursor] ?? '';
        const next = codeWithoutComments[cursor + 1] ?? '';
        if (ch === '<') angleDepth += 1;
        else if (ch === '>' && angleDepth > 0) angleDepth -= 1;
        else if (ch === '(') parenDepth += 1;
        else if (ch === ')' && parenDepth > 0) parenDepth -= 1;
        else if (ch === '{') braceDepth += 1;
        else if (ch === '}' && braceDepth > 0) braceDepth -= 1;
        else if (
          ch === '=' &&
          next === '>' &&
          angleDepth === 0 &&
          parenDepth === 0 &&
          braceDepth === 0
        ) {
          break;
        }
        cursor += 1;
      }
    }

    if (codeWithoutComments.slice(cursor, cursor + 2) !== '=>') {
      continue;
    }
    const afterArrow = skipWhitespace(codeWithoutComments, cursor + 2);
    if (codeWithoutComments[afterArrow] !== '{') {
      continue;
    }
    const bodyEnd = findMatchingDelimiter(codeWithoutComments, afterArrow, '{', '}');
    if (bodyEnd === -1) continue;

    const body = codeWithoutComments.slice(afterArrow + 1, bodyEnd);
    const hasInlineUseServer = /^\s*(['"])use server\1\s*;?/.test(body);

    if ((hasTopLevelUseServer && isExported) || hasInlineUseServer) {
      if (!seenOffsets.has(afterArrow)) {
        seenOffsets.add(afterArrow);
        const tokenOffset = match[0].search(/\S/);
        actions.push({
          name,
          params,
          body,
          declarationIndex: match.index + (tokenOffset >= 0 ? tokenOffset : 0),
          bodyStartIndex: afterArrow + 1,
          isGuardedWrapper: false,
        });
      }
    }
  }

  // 3. Guarded server action wrapper: export const foo = createGuardedServerAction({ ... })
  if (hasTopLevelUseServer) {
    const wrapperRe =
      /(?:^|\n)\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*createGuardedServerAction\s*(?:<[\s\S]*?>)?\s*\(/g;
    while ((match = wrapperRe.exec(codeWithoutComments)) !== null) {
      const name = match[1] ?? 'anonymous';
      const callIdx = codeWithoutComments.indexOf('createGuardedServerAction', match.index);
      const openParen = codeWithoutComments.indexOf('(', callIdx);
      if (openParen === -1) continue;
      const closeParen = findMatchingDelimiter(codeWithoutComments, openParen, '(', ')');
      if (closeParen === -1) continue;
      const inner = codeWithoutComments.slice(openParen + 1, closeParen);
      if (!seenOffsets.has(openParen)) {
        seenOffsets.add(openParen);
        const tokenOffset = match[0].search(/\S/);
        actions.push({
          name,
          params: 'guardedInput',
          body: inner,
          declarationIndex: match.index + (tokenOffset >= 0 ? tokenOffset : 0),
          bodyStartIndex: openParen + 1,
          isGuardedWrapper: true,
        });
      }
    }
  }

  return actions;
}

export function extractReturnStatements(
  body: string,
  bodyStartOffset: number,
): ParsedReturnStatement[] {
  const results: ParsedReturnStatement[] = [];
  const returnRe = /\breturn\b/g;
  let match: RegExpExecArray | null;

  while ((match = returnRe.exec(body)) !== null) {
    const start = match.index + 'return'.length;
    let i = start;
    // Skip spaces/tabs (not newlines, because `return\n` is ASI)
    while (i < body.length && (body[i] === ' ' || body[i] === '\t')) {
      i += 1;
    }
    if (i >= body.length || body[i] === '\n' || body[i] === '\r' || body[i] === ';') {
      continue;
    }

    let parenDepth = 0;
    let braceDepth = 0;
    let bracketDepth = 0;
    let mode: 'code' | 'single' | 'double' | 'template' = 'code';

    let end = i;
    while (end < body.length) {
      const ch = body[end] ?? '';
      if (mode === 'single') {
        if (ch === '\\') end += 1;
        else if (ch === "'") mode = 'code';
        end += 1;
        continue;
      }
      if (mode === 'double') {
        if (ch === '\\') end += 1;
        else if (ch === '"') mode = 'code';
        end += 1;
        continue;
      }
      if (mode === 'template') {
        if (ch === '\\') end += 1;
        else if (ch === '`') mode = 'code';
        end += 1;
        continue;
      }

      if (ch === "'") {
        mode = 'single';
      } else if (ch === '"') {
        mode = 'double';
      } else if (ch === '`') {
        mode = 'template';
      } else if (ch === '(') {
        parenDepth += 1;
      } else if (ch === ')' && parenDepth > 0) {
        parenDepth -= 1;
      } else if (ch === '{') {
        braceDepth += 1;
      } else if (ch === '}') {
        if (braceDepth > 0) {
          braceDepth -= 1;
        } else {
          break;
        }
      } else if (ch === '[') {
        bracketDepth += 1;
      } else if (ch === ']' && bracketDepth > 0) {
        bracketDepth -= 1;
      } else if (
        ch === ';' &&
        parenDepth === 0 &&
        braceDepth === 0 &&
        bracketDepth === 0
      ) {
        break;
      } else if (
        ch === '\n' &&
        parenDepth === 0 &&
        braceDepth === 0 &&
        bracketDepth === 0
      ) {
        // Check if next non-whitespace line continues the expression (e.g. `.` or `?` or `+`)
        const rest = body.slice(end + 1).trimStart();
        if (!/^[.?+:&|]/.test(rest)) {
          break;
        }
      }
      end += 1;
    }

    const expression = body.slice(i, end).trim();
    if (expression.length > 0) {
      results.push({
        expression,
        index: bodyStartOffset + match.index,
      });
    }
    returnRe.lastIndex = end;
  }

  return results;
}

export function extractJsxPropExpressions(codeWithoutComments: string): ParsedJsxProp[] {
  const results: ParsedJsxProp[] = [];
  const propRe = /\b([A-Za-z_$][\w$-]*)\s*=\s*\{/g;
  let match: RegExpExecArray | null;

  while ((match = propRe.exec(codeWithoutComments)) !== null) {
    const propName = match[1];
    if (!propName) continue;

    // Ensure this looks like a JSX attribute (preceded by whitespace or `<Tag ...`), not JS destructuring default `= {`
    const before = codeWithoutComments.slice(Math.max(0, match.index - 25), match.index);
    if (/(?:const|let|var|return|=>|:)\s*$/.test(before)) {
      continue;
    }

    const openBrace = codeWithoutComments.indexOf('{', match.index);
    if (openBrace === -1) continue;
    const closeBrace = findMatchingDelimiter(codeWithoutComments, openBrace, '{', '}');
    if (closeBrace === -1) continue;

    const expression = codeWithoutComments.slice(openBrace + 1, closeBrace).trim();
    if (expression.length > 0) {
      results.push({
        propName,
        expression,
        index: match.index,
      });
    }
  }

  return results;
}
