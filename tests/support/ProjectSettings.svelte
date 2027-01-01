<script lang="ts">
  // The project's settings page under the context its layout gives it.
  import { createProjectContext } from '../../src/lib/project-context.svelte';
  import Page from '../../src/routes/projects/[id]/settings/general/+page.svelte';

  const project = createProjectContext(async () => ({ data: { id: 'p1', name: 'One', permissions: { read: true, configure: true } } as never }));
  void project.load('p1');
</script>

<Page />
