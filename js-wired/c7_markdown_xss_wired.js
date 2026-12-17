// CASE:C7 Stored XSS through Markdown (wired reading). Snyk Customer line verbatim, plus the brief's fetch caller.
import { marked } from "marked";

export function render(element, comment) {
  element.innerHTML = marked.parse(comment.body);   // raw HTML allowed by default // CASE:C7 SINK
}

fetch("/api/comments/1").then(r => r.json()).then(comment => render(document.getElementById("c"), comment)); // CASE:C7-wired CALLER
