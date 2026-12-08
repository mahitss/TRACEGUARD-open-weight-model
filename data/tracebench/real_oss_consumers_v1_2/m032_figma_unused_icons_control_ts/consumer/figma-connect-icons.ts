const fileUrl = process.env.FILE_URL || `https://figma.com/file/`

/**
 * Fetch all published components from the figma file
 *
 * @returns a list of components
 */
async function fetchPublishedFileComponents() {
  if (!process.env.FIGMA_ACCESS_TOKEN) {
    throw new Error('FIGMA_ACCESS_TOKEN env variable is not set')
  }
  const url = `${apiUrl}${FIGMA_FILE_KEY}/components`
  const res = await fetch(url, {
    headers: {'X-Figma-Token': process.env.FIGMA_ACCESS_TOKEN},
  })
  if (!res.ok) {
    const txt = await res.text()
    throw new Error(`Failed to fetch ${url.toString()}: ${res.status}\n\n${txt}`)
  }
  const json = (await res.json()) as PublishedFileComponentsResponse
  return json.meta.components
}

/**
 * Gets the id and name of a figma component, and filters out
 * components that are not icons.
 *
