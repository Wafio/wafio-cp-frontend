<!-- The project overview page under the context its layout gives it. -->
<script lang="ts">
  import { createProjectContext } from '../../src/lib/project-context.svelte';
  import Page from '../../src/routes/projects/[id]/+page.svelte';

  createProjectContext();
</script>

<Page />
