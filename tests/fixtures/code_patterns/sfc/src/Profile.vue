<!-- Fixture for the code pattern scan (not real code): a Vue component with risky lines in its
     template and in both script blocks. A line that must be caught ends in "expect: <rule>".
     Uses: Vue 3 (never installed or run). Used by: tests/test_code_patterns_sfc.py. -->
<template>
  <section>
    <div v-html="bio"></div> <!-- expect: sf/html-from-values -->
    <div v-html="'<b>fixed</b>'"></div>
    <p class="note" :innerHTML="note"></p> <!-- expect: sf/html-from-values -->
    <span>{{ name }}</span>
  </section>
</template>

<!--
<script>
eval(commentedOut)
</script>
-->

<script lang="ts">
import { createHash } from 'node:crypto'

export function fingerprint(value: string): string {
  return createHash('md5').update(value).digest('hex') // expect: sf/weak-hash
}
</script>

<script setup lang="ts" generic="T extends Record<string, unknown>">
import { ref } from 'vue'

const props = defineProps<{ name: string; bio: string; note: string; formula: string }>()
const shown = ref<T | null>(null)

function preview(el: HTMLElement): void {
  el.innerHTML = props.bio // expect: sf/html-from-values
  el.innerHTML = ''
}

function compute(): unknown {
  return new Function('x', props.formula)(1) // expect: sf/dynamic-code
}
</script>

<style scoped>
.note::after { content: 'v-html="x"'; }
</style>
