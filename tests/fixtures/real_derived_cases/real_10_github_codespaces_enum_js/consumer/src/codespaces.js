export async function getRepoMachines(owner, repo) {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}/codespaces/machines`);
  const { machines } = await res.json();
  return machines;
}
