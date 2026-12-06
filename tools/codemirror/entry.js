// Bundled into app/static/vendor/codemirror.js as window.CM by build.sh.
import { EditorView, basicSetup } from "codemirror";
import { EditorState } from "@codemirror/state";
import { keymap } from "@codemirror/view";
import { indentWithTab } from "@codemirror/commands";
import { indentUnit, StreamLanguage } from "@codemirror/language";
import { oneDark } from "@codemirror/theme-one-dark";
import { yaml } from "@codemirror/lang-yaml";
import { json } from "@codemirror/lang-json";
import { xml } from "@codemirror/lang-xml";
import { python } from "@codemirror/lang-python";
import { markdown } from "@codemirror/lang-markdown";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { properties } from "@codemirror/legacy-modes/mode/properties";

const languages = {
  yaml, json, xml, python, markdown,
  bash: () => StreamLanguage.define(shell),
  ini: () => StreamLanguage.define(properties),
};

window.CM = { EditorView, EditorState, basicSetup, keymap, indentWithTab, indentUnit, oneDark, languages };
