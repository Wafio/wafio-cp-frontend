<!-- The project settings page under the context the project layout gives it. -->
<script lang="ts">
  import { createProjectContext } from '../../src/lib/project-context.svelte';
  import Page from '../../src/routes/projects/[id]/settings/general/+page.svelte';

  void createProjectContext().load('p1');
</script>

<Page />
