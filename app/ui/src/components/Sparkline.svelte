<script lang="ts">
  import uPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  import { resolveColor, withAlpha } from "../lib/format";

  let { values, color = "var(--accent)", height = 44 }: { values: number[]; color?: string; height?: number } = $props();

  let container: HTMLDivElement | null = $state(null);
  let width = $state(100);
  let plot: uPlot | null = null;

  $effect(() => {
    const data = [values.map((_, i) => i), values] as uPlot.AlignedData;
    const box = container;
    if (plot) {
      plot.setData(data);
      return;
    }
    if (!box) return;
    const stroke = resolveColor(color);
    const fill = withAlpha(color, 0.12);
    const opts: uPlot.Options = {
      width: Math.max(40, width),
      height,
      cursor: { show: false },
      legend: { show: false },
      axes: [{ show: false }, { show: false }],
      scales: {
        x: { time: false, auto: false, range: (_u, _min, _max) => [0, Math.max(1, values.length - 1)] },
        y: {
          auto: true,
          range: (_u, min, max) => {
            if (min === max) return [min - 1, max + 1];
            const pad = (max - min) * 0.15;
            return [min - pad, max + pad];
          },
        },
      },
      series: [
        {},
        {
          stroke,
          width: 1.5,
          fill,
          points: { show: false },
        },
      ],
    };
    plot = new uPlot(opts, data, box);
    return () => {
      plot?.destroy();
      plot = null;
    };
  });

  // keep width fresh for resizes
  $effect(() => {
    void values;
    if (container) width = container.clientWidth;
  });
</script>

<div class="spark" bind:this={container} bind:clientWidth={width}></div>
