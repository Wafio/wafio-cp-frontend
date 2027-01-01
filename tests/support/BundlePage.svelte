<!-- A WAF agent page under the context the project layout gives it. -->
<script lang="ts">
  import type { Component } from 'svelte';
  import { createProjectContext } from '../../src/lib/project-context.svelte';

  let { view: View }: { view: Component } = $props();

  const project = createProjectContext(async () => ({ data: { id: 'p1', name: 'One', permissions: { read: true, configure: true } } as never }));
  void project.load('p1');
</script>

<View />
