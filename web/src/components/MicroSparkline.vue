<!--
  Zero-dependency pure-SVG micro sparkline (polyline + soft fill).
  Decorative only (caller prints numerical values alongside); hidden from AT.
-->
<template>
  <svg
    v-if="validPoints.length >= 2"
    class="micro-spark"
    :viewBox="`0 0 ${width} ${height}`"
    :style="{ width: `${width}px`, height: `${height}px` }"
    preserveAspectRatio="none"
    aria-hidden="true"
  >
    <polygon
      v-if="fill && areaPoints"
      :points="areaPoints"
      :fill="color"
      fill-opacity="0.14"
      stroke="none"
    />
    <polyline
      :points="linePoints"
      fill="none"
      :stroke="color"
      stroke-width="1.5"
      stroke-linecap="round"
      stroke-linejoin="round"
      vector-effect="non-scaling-stroke"
    />
  </svg>
</template>

<script setup>
import { computed } from 'vue'
import { asArray } from '../lib/finite.js'

const props = defineProps({
  points: { type: Array, default: () => [] },
  width: { type: Number, default: 56 },
  height: { type: Number, default: 18 },
  color: { type: String, default: 'var(--accent)' },
  fill: { type: Boolean, default: true },
})

const validPoints = computed(() =>
  asArray(props.points)
    .map(Number)
    .filter(n => Number.isFinite(n)),
)

const coords = computed(() => {
  const pts = validPoints.value
  if (pts.length < 2) return []
  const w = Math.max(4, Number(props.width) || 56)
  const h = Math.max(4, Number(props.height) || 18)
  const pad = 1.5
  const min = Math.min(...pts)
  const max = Math.max(...pts)
  const span = max - min
  const dx = w / (pts.length - 1)
  return pts.map((v, i) => {
    const x = +(i * dx).toFixed(2)
    const y = span <= 1e-6
      ? +(h / 2).toFixed(2)
      : +((h - pad) - ((v - min) / span) * (h - pad * 2)).toFixed(2)
    return { x, y }
  })
})

const linePoints = computed(() =>
  coords.value.map(c => `${c.x},${c.y}`).join(' '),
)

const areaPoints = computed(() => {
  const c = coords.value
  if (c.length < 2) return ''
  const h = Math.max(4, Number(props.height) || 18)
  return `0,${h} ${linePoints.value} ${c[c.length - 1].x},${h}`
})
</script>

<style scoped>
.micro-spark {
  display: inline-block;
  vertical-align: middle;
  flex-shrink: 0;
}
</style>
