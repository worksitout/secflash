<!-- Fixture for the code pattern scan (not real code): a Svelte component with risky lines in its
     markup and in both script blocks. A line that must be caught ends in "expect: <rule>".
     Uses: Svelte 5 (never installed or run). Used by: tests/test_code_patterns_sfc.py. -->
<script module>
  export function run(code) {
    return eval(code) // expect: security/detect-eval-with-expression
  }
</script>

<script lang="ts">
  let { posts, formula }: { posts: { id: number; body: string }[]; formula: string } = $props()
  let count = $state(0)
  $: doubled = count * 2

  function label(el: HTMLElement, text: string): void {
    el.outerHTML = text // expect: sf/html-from-values
  }

  const calc = new Function('x', formula) // expect: sf/dynamic-code
</script>

<script type="application/ld+json">
  { "@context": "https://schema.org", "@type": "Blog" }
</script>

{#each posts as post (post.id)}
  <article>{@html post.body}</article> <!-- expect: sf/html-from-values -->
  <footer>{@html render({ text: post.body, close: '}' })}</footer> <!-- expect: sf/html-from-values -->
{/each}
<p>{@html '<b>fixed</b>'}</p>
<p>{doubled} {calc(1)}</p>

<style>
  article { margin: 0; }
</style>
