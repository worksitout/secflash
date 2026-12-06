<!-- Fixture for the code pattern scan (not real code): a Vue component nothing may be reported in.
     Uses: Vue 3 (never installed or run). Used by: tests/test_code_patterns_sfc.py. -->
<script setup>
import { computed } from 'vue'

const props = defineProps({ title: String })
const shout = computed(() => props.title.toUpperCase())
const data = await fetch('/api/items').then((r) => r.json())
</script>

<template>
  <h1 v-text="shout"></h1>
  <ul>
    <li v-for="item in data" :key="item.id">{{ item.name }}</li>
  </ul>
</template>
