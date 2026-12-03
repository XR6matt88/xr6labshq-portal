function normaliseHit(hit, communitySlug, communityTitle) {
  const metadata = hit.metadata || {};
  const creators = (metadata.creators || []).map((c) => {
    const cleanOrcid = c.orcid
      ? String(c.orcid).replace(/^https?:\/\/orcid\.org\//i, '').trim()
      : null;
    return {
      name: c.name || 'Unknown Author',
      affiliation: c.affiliation || '',
      orcid: cleanOrcid
    };
  });

  let resourceType = 'publication';
  if (metadata.resource_type) {
    if (metadata.resource_type.id) {
      resourceType = metadata.resource_type.id;
    } else if (metadata.resource_type.subtype) {
      resourceType = `${metadata.resource_type.type}-${metadata.resource_type.subtype}`;
    } else if (metadata.resource_type.type) {
      resourceType = metadata.resource_type.type;
    }
  }

  return {
    zenodo_id: String(hit.id),
    concept_doi: hit.conceptdoi || null,
    version_doi: hit.doi || metadata.doi || '',
    community_slug: communitySlug,
    community_title: communityTitle,
    title: metadata.title || 'Untitled Record',
    abstract: metadata.description || '',
    resource_type: resourceType,
    publication_date: metadata.publication_date || '',
    license_id: metadata.license?.id || null,
    access_right: metadata.access_right || 'open',
    zenodo_url: hit.links?.self_html || hit.links?.html || `https://zenodo.org/records/${hit.id}`,
    authors_json: JSON.stringify(creators),
    creators
  };
}

function hitBelongsToCommunity(hit, communitySlug) {
  const target = String(communitySlug || '').trim().toLowerCase();
  if (!target) return false;

  const metaCommunities = hit?.metadata?.communities;
  if (Array.isArray(metaCommunities)) {
    const matched = metaCommunities.some((item) => {
      const id = typeof item === 'string' ? item : (item?.id || item?.slug || '');
      return String(id).trim().toLowerCase() === target;
    });
    if (matched) return true;
  }

  const parentIds = hit?.parent?.communities?.ids;
  if (Array.isArray(parentIds)) {
    const matchedParent = parentIds.some(
      (id) => String(id).trim().toLowerCase() === target
    );
    if (matchedParent) return true;
  }

  return false;
}

function resolveNextUrl(nextLink) {
  if (!nextLink) return null;
  if (/^https?:\/\//i.test(nextLink)) return nextLink;
  return new URL(nextLink, 'https://zenodo.org').toString();
}

async function fetchPaginatedEndpoint(startUrl, communitySlug) {
  const verifiedHits = [];
  const seenIds = new Set();
  let rawCount = 0;
  let rejectedCount = 0;
  let nextUrl = startUrl;
  let pageGuard = 0;

  while (nextUrl && pageGuard < 10) {
    pageGuard += 1;
    const response = await fetch(nextUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'XR6-Labs-HQ-Portal/1.0 (mailto:hq@ac.xr6labs.com)',
        'Accept': 'application/json'
      }
    });

    if (!response.ok) {
      const errText = await response.text().catch(() => '');
      throw new Error(`Zenodo API HTTP ${response.status}: ${errText.slice(0, 150)}`);
    }

    const payload = await response.json();
    const hits = payload.hits?.hits || [];
    rawCount += hits.length;

    for (const hit of hits) {
      const id = String(hit?.id || '');
      if (!id || seenIds.has(id)) continue;
      if (!hitBelongsToCommunity(hit, communitySlug)) {
        rejectedCount += 1;
        continue;
      }
      seenIds.add(id);
      verifiedHits.push(hit);
    }

    // Jika halaman pertama mengembalikan rekod tetapi 0 sah milik komuniti, hentikan serta-merta
    if (pageGuard === 1 && hits.length > 0 && verifiedHits.length === 0) {
      throw new Error(`Zenodo search mismatch for ${communitySlug}: 0/${hits.length} verified`);
    }

    nextUrl = resolveNextUrl(payload.links?.next || null);
  }

  return { hits: verifiedHits, rawCount, rejectedCount };
}

async function fetchCommunityHits(communitySlug) {
  const primaryUrl = `https://zenodo.org/api/records?communities=${encodeURIComponent(communitySlug)}&size=25&sort=newest`;
  const fallbackUrl = `https://zenodo.org/api/communities/${encodeURIComponent(communitySlug)}/records?size=25&sort=newest`;

  try {
    return await fetchPaginatedEndpoint(primaryUrl, communitySlug);
  } catch (primaryErr) {
    try {
      return await fetchPaginatedEndpoint(fallbackUrl, communitySlug);
    } catch (fallbackErr) {
      throw new Error(`${primaryErr.message} | Fallback: ${fallbackErr.message}`);
    }
  }
}

export async function syncZenodoCommunity(env, communitySlug, communityTitle) {
  if (!communitySlug || !env.DB) {
    return { ok: false, error: 'Missing communitySlug or DB binding' };
  }

  try {
    const { hits, rawCount, rejectedCount } = await fetchCommunityHits(communitySlug);
    const verifiedIdSet = new Set();

    for (const rawHit of hits) {
      const rec = normaliseHit(rawHit, communitySlug, communityTitle);
      verifiedIdSet.add(rec.zenodo_id);

      await env.DB.prepare(`
        INSERT INTO zenodo_records (
          zenodo_id, concept_doi, version_doi, community_slug, community_title,
          title, abstract, resource_type, publication_date, license_id,
          access_right, zenodo_url, authors_json, synced_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(zenodo_id) DO UPDATE SET
          concept_doi = excluded.concept_doi,
          version_doi = excluded.version_doi,
          community_slug = excluded.community_slug,
          community_title = excluded.community_title,
          title = excluded.title,
          abstract = excluded.abstract,
          resource_type = excluded.resource_type,
          publication_date = excluded.publication_date,
          license_id = excluded.license_id,
          access_right = excluded.access_right,
          zenodo_url = excluded.zenodo_url,
          authors_json = excluded.authors_json,
          synced_at = CURRENT_TIMESTAMP
      `).bind(
        rec.zenodo_id,
        rec.concept_doi,
        rec.version_doi,
        rec.community_slug,
        rec.community_title,
        rec.title,
        rec.abstract,
        rec.resource_type,
        rec.publication_date,
        rec.license_id,
        rec.access_right,
        rec.zenodo_url,
        rec.authors_json
      ).run();

      for (const creator of rec.creators) {
        if (creator.orcid) {
          const member = await env.DB.prepare(
            `SELECT id FROM members WHERE orcid_id = ? AND orcid_verified = 1 AND status = 'active'`
          ).bind(creator.orcid).first();
          if (member) {
            await env.DB.prepare(`
              INSERT OR IGNORE INTO member_publications (id, member_id, zenodo_id, match_method)
              VALUES (?, ?, ?, 'orcid_auto')
            `).bind(`${member.id}-${rec.zenodo_id}`, member.id, rec.zenodo_id).run();
          }
        }
      }
    }

    // Padam entri lapuk atau rekod luar yang tersesat dalam D1 bagi komuniti ini
    let deletedCount = 0;
    if (verifiedIdSet.size > 0) {
      const existing = await env.DB.prepare(
        `SELECT zenodo_id FROM zenodo_records WHERE community_slug = ?`
      ).bind(communitySlug).all();

      for (const row of existing?.results || []) {
        const existingId = String(row.zenodo_id);
        if (!verifiedIdSet.has(existingId)) {
          await env.DB.prepare(
            `DELETE FROM member_publications WHERE zenodo_id = ?`
          ).bind(existingId).run();
          await env.DB.prepare(
            `DELETE FROM zenodo_records WHERE zenodo_id = ? AND community_slug = ?`
          ).bind(existingId, communitySlug).run();
          deletedCount += 1;
        }
      }
    }

    await env.DB.prepare(`
      INSERT INTO sync_logs (id, community_slug, records_fetched, status)
      VALUES (?, ?, ?, 'success')
    `).bind(crypto.randomUUID(), communitySlug, hits.length).run();

    return {
      ok: true,
      communitySlug,
      count: hits.length,
      rawFetched: rawCount,
      rejectedExternal: rejectedCount,
      removedStale: deletedCount
    };
  } catch (err) {
    await env.DB.prepare(`
      INSERT INTO sync_logs (id, community_slug, records_fetched, status, error_message)
      VALUES (?, ?, 0, 'error', ?)
    `).bind(crypto.randomUUID(), communitySlug, err.message).run();
    return { ok: false, communitySlug, error: err.message };
  }
}

export async function syncAllCommunities(env) {
  const mainSlug = env.ZENODO_COMMUNITY_SLUG || 'xr6labshqhub';
  const sassiSlug = env.ZENODO_SASSI_SLUG || 'xr6-bsa-sassi';

  const resMain = await syncZenodoCommunity(env, mainSlug, 'XR6 Labs HQ – Research Hub');
  const resSassi = await syncZenodoCommunity(env, sassiSlug, 'XR6 BSA – SASSI Academic Programme');
  return { main: resMain, sassi: resSassi };
}
