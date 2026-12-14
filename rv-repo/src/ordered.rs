use futures::stream::{self, StreamExt};

/// Runs one future per item with bounded concurrency and returns results in
/// the input order. Completion order is intentionally hidden so callers can
/// report the first failure consistently for the same lock or repository
/// listing.
pub async fn in_order<T, R, F, Fut>(
    items: impl IntoIterator<Item = T>,
    concurrency: usize,
    task: F,
) -> Vec<R>
where
    F: Fn(T) -> Fut,
    Fut: std::future::Future<Output = R>,
{
    let mut results: Vec<(usize, R)> = stream::iter(items.into_iter().enumerate())
        .map(|(index, item)| {
            let result = task(item);
            async move { (index, result.await) }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[tokio::test]
    async fn results_follow_input_order() {
        let results = super::in_order([0_u8, 1, 2], 3, |item| async move {
            tokio::time::sleep(Duration::from_millis(u64::from(2 - item))).await;
            item
        })
        .await;
        assert_eq!(results, [0, 1, 2]);
    }
}
