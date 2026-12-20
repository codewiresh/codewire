//! Shared URL-backed search, sort, filter, and pagination helpers for Admin
//! list screens (`/admin/organizations/` and `/admin/accounts/`).

pub(crate) const DEFAULT_PER_PAGE: usize = 25;
const ALLOWED_PER_PAGE: [usize; 4] = [10, 25, 50, 100];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SortDir {
    Asc,
    Desc,
}

impl SortDir {
    pub(crate) fn parse(raw: &str, default: Self) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "asc" => Self::Asc,
            "desc" => Self::Desc,
            _ => default,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    pub(crate) fn opposite(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }

    pub(crate) fn aria_sort(self) -> &'static str {
        match self {
            Self::Asc => "ascending",
            Self::Desc => "descending",
        }
    }
}

/// Normalize `per_page` to one of the supported page sizes (default 25).
pub(crate) fn normalize_per_page(raw: usize) -> usize {
    if ALLOWED_PER_PAGE.contains(&raw) {
        raw
    } else {
        DEFAULT_PER_PAGE
    }
}

/// Normalize search query (trimmed, capped to 200 chars).
pub(crate) fn normalize_search(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= 200 {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(200).collect()
    }
}

/// Case-insensitive substring check against a normalized lowercase needle.
pub(crate) fn contains_icase(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    haystack.to_ascii_lowercase().contains(needle_lower)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SortHeaderView {
    pub(crate) url: String,
    pub(crate) aria_sort: &'static str,
    pub(crate) active: bool,
    pub(crate) dir: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilterTabView {
    pub(crate) key: &'static str,
    pub(crate) label: &'static str,
    pub(crate) count: usize,
    pub(crate) url: String,
    pub(crate) active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TablePaginationView {
    pub(crate) page: usize,
    pub(crate) per_page: usize,
    pub(crate) total_items: usize,
    pub(crate) total_all: usize,
    pub(crate) total_pages: usize,
    pub(crate) start_index: usize,
    pub(crate) end_index: usize,
    pub(crate) has_previous: bool,
    pub(crate) has_next: bool,
    pub(crate) previous_url: String,
    pub(crate) next_url: String,
}

impl Default for TablePaginationView {
    fn default() -> Self {
        Self {
            page: 1,
            per_page: DEFAULT_PER_PAGE,
            total_items: 0,
            total_all: 0,
            total_pages: 1,
            start_index: 0,
            end_index: 0,
            has_previous: false,
            has_next: false,
            previous_url: String::new(),
            next_url: String::new(),
        }
    }
}

/// Parameters needed to construct canonical URLs for an admin list page.
#[derive(Clone, Debug)]
pub(crate) struct ListUrlBuilder<'a> {
    pub(crate) base_path: &'a str,
    pub(crate) q: &'a str,
    pub(crate) filter: &'a str,
    pub(crate) sort: &'a str,
    pub(crate) dir: SortDir,
    pub(crate) per_page: usize,
    pub(crate) default_sort: &'a str,
    pub(crate) default_dir: SortDir,
}

impl<'a> ListUrlBuilder<'a> {
    pub(crate) fn url_for(
        &self,
        q: &str,
        filter: &str,
        sort: &str,
        dir: SortDir,
        page: usize,
    ) -> String {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        if !q.is_empty() {
            ser.append_pair("q", q);
        }
        if !filter.is_empty() && filter != "all" {
            ser.append_pair("filter", filter);
        }
        if sort != self.default_sort || dir != self.default_dir {
            ser.append_pair("sort", sort);
            ser.append_pair("dir", dir.as_str());
        }
        if page > 1 {
            ser.append_pair("page", &page.to_string());
        }
        if self.per_page != DEFAULT_PER_PAGE {
            ser.append_pair("per_page", &self.per_page.to_string());
        }
        let encoded = ser.finish();
        if encoded.is_empty() {
            self.base_path.to_owned()
        } else {
            format!("{}?{encoded}", self.base_path)
        }
    }

    pub(crate) fn sort_header(&self, column: &str, initial_dir: SortDir) -> SortHeaderView {
        let active = self.sort == column;
        let next_dir = if active {
            self.dir.opposite()
        } else {
            initial_dir
        };
        SortHeaderView {
            url: self.url_for(self.q, self.filter, column, next_dir, 1),
            aria_sort: if active { self.dir.aria_sort() } else { "none" },
            active,
            dir: if active { self.dir.as_str() } else { "" },
        }
    }

    pub(crate) fn filter_tab(
        &self,
        key: &'static str,
        label: &'static str,
        count: usize,
    ) -> FilterTabView {
        FilterTabView {
            key,
            label,
            count,
            url: self.url_for(self.q, key, self.sort, self.dir, 1),
            active: self.filter == key,
        }
    }

    pub(crate) fn clear_search_url(&self) -> String {
        self.url_for("", self.filter, self.sort, self.dir, 1)
    }

    pub(crate) fn clear_all_url(&self) -> String {
        self.url_for("", "all", self.default_sort, self.default_dir, 1)
    }

    /// Paginate `items` in place and return the pagination view.
    pub(crate) fn paginate<T>(
        &self,
        items: &mut Vec<T>,
        requested_page: usize,
        total_all: usize,
    ) -> TablePaginationView {
        let total_items = items.len();
        let per_page = self.per_page;
        let total_pages = total_items.div_ceil(per_page).max(1);
        let page = requested_page.clamp(1, total_pages);
        let offset = (page - 1) * per_page;
        let slice_end = (offset + per_page).min(total_items);
        if offset > 0 || slice_end < total_items {
            let drained: Vec<T> = items.drain(offset..slice_end).collect();
            *items = drained;
        }
        let (start_index, end_index) = if total_items == 0 {
            (0, 0)
        } else {
            (offset + 1, slice_end)
        };
        let has_previous = page > 1;
        let has_next = page < total_pages;
        TablePaginationView {
            page,
            per_page,
            total_items,
            total_all,
            total_pages,
            start_index,
            end_index,
            has_previous,
            has_next,
            previous_url: if has_previous {
                self.url_for(self.q, self.filter, self.sort, self.dir, page - 1)
            } else {
                String::new()
            },
            next_url: if has_next {
                self.url_for(self.q, self.filter, self.sort, self.dir, page + 1)
            } else {
                String::new()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_urls_omit_defaults_and_preserve_active_state() {
        let builder = ListUrlBuilder {
            base_path: "/admin/organizations/",
            q: "",
            filter: "all",
            sort: "created",
            dir: SortDir::Desc,
            per_page: DEFAULT_PER_PAGE,
            default_sort: "created",
            default_dir: SortDir::Desc,
        };
        assert_eq!(
            builder.url_for("", "all", "created", SortDir::Desc, 1),
            "/admin/organizations/"
        );
        assert_eq!(
            builder.url_for("acme", "active", "name", SortDir::Asc, 2),
            "/admin/organizations/?q=acme&filter=active&sort=name&dir=asc&page=2"
        );
        let name_sort = builder.sort_header("name", SortDir::Asc);
        assert_eq!(name_sort.aria_sort, "none");
        assert!(!name_sort.active);
        assert_eq!(name_sort.url, "/admin/organizations/?sort=name&dir=asc");
        let created_sort = builder.sort_header("created", SortDir::Desc);
        assert_eq!(created_sort.aria_sort, "descending");
        assert!(created_sort.active);
        assert_eq!(
            created_sort.url,
            "/admin/organizations/?sort=created&dir=asc"
        );
    }

    #[test]
    fn paginate_clamps_page_and_computes_bounds() {
        let builder = ListUrlBuilder {
            base_path: "/admin/accounts/",
            q: "ada",
            filter: "waiting",
            sort: "name",
            dir: SortDir::Asc,
            per_page: 10,
            default_sort: "priority",
            default_dir: SortDir::Asc,
        };
        let mut items: Vec<usize> = (1..=23).collect();
        let page = builder.paginate(&mut items, 2, 50);
        assert_eq!(items, (11..=20).collect::<Vec<_>>());
        assert_eq!(page.page, 2);
        assert_eq!(page.total_pages, 3);
        assert_eq!(page.start_index, 11);
        assert_eq!(page.end_index, 20);
        assert!(page.has_previous);
        assert!(page.has_next);
        assert_eq!(
            page.previous_url,
            "/admin/accounts/?q=ada&filter=waiting&sort=name&dir=asc&per_page=10"
        );
        assert_eq!(
            page.next_url,
            "/admin/accounts/?q=ada&filter=waiting&sort=name&dir=asc&page=3&per_page=10"
        );

        let mut empty: Vec<usize> = Vec::new();
        let empty_page = builder.paginate(&mut empty, 99, 50);
        assert_eq!(empty_page.page, 1);
        assert_eq!(empty_page.total_pages, 1);
        assert_eq!(empty_page.start_index, 0);
        assert_eq!(empty_page.end_index, 0);
        assert!(!empty_page.has_previous);
        assert!(!empty_page.has_next);
    }
}
