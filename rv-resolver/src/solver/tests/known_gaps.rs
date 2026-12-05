//! Behavior checked against Maven 3.10.0, solved in the 3.10 mode.

use super::*;

fn maven_310(backend: MockBackend) -> MockBackend {
    MockBackend {
        mode: MavenMode::Maven310,
        ..backend
    }
}

/// Maven reads a losing range's preferred version even when a nearer soft
/// pin already satisfies the range. That discovers a relocation onto a
/// managed coordinate and drops the soft pin once the groups merge.
#[tokio::test]
async fn losing_range_relocation_discovers_managed_target() {
    let backend = maven_310(MockBackend::default())
        .with_project(&coord("test:a:1"), vec![])
        .with_project(&coord("test:b:1"), vec![])
        .with_project(&coord("test:b:2"), vec![])
        .with_project(&coord("test:p:1"), vec![dep("test", "a", "[1,3)")])
        .with_versions("test", "a", vec!["1", "2"])
        .with_relocated_project(
            &coord("test:a:2"),
            Relocation {
                group_id: None,
                artifact_id: Some("b".into()),
                version: Some("1".into()),
                message: None,
            },
            vec![],
        );
    let constraints = managed("test", "b", "[2]");
    let graph = Solver::new(&backend)
        .with_management(constraints)
        .solve(SolverRoot {
            coord: coord("test:root:1"),
            dependencies: vec![dep("test", "a", "1"), dep("test", "p", "1")],
            scope: Scope::Compile,
        })
        .await
        .unwrap();
    assert_eq!(find_version(&graph, "test", "a"), None);
    assert_eq!(find_version(&graph, "test", "b"), Some("2".into()));
    assert_eq!(find_version(&graph, "test", "p"), Some("1".into()));
}

/// a:2 closes a cycle below a:1, so it shares a:1's children and wins
/// without its own `q:1`, in Maven 3.9.12 and 3.10.0 alike.
#[tokio::test]
async fn cyclic_declaration_keeps_the_winner_children() {
    for mode in [MavenMode::Maven39, MavenMode::Maven310] {
        let backend = MockBackend {
            mode,
            ..backend(&[
                "a:1 > b:1",
                "d:1 > b:1",
                "b:1 > a:[2,2]",
                "a:2 > q:1",
                "q:1",
            ])
        };
        let solved = Solver::new(&backend).solve(root("a:1 d:1")).await;
        assert_eq!(render(solved), "a:2 b:1 d:1", "in {mode}");
    }
}

/// A deeper hard range that relocates joins the nearer soft winner's group
/// and then loses mediation. Maven 3.10.0 keeps `old:lib:1` with its
/// children and drops `new:lib:2`.
#[tokio::test]
async fn relocated_range_loses_to_nearer_soft_with_children() {
    let backend = backend(&[
        "old:lib:1 > child:1",
        "child:1",
        "old:lib:2 => new:lib:2",
        "new:lib:2",
        "b:1 > old:lib:[2,3)",
        "versions old:lib 1 2",
    ]);
    let backend = maven_310(backend);
    let solved = Solver::new(&backend).solve(root("old:lib:1 b:1")).await;
    assert_eq!(render(solved), "b:1 child:1 old:lib:1");
}

/// Conflict resolution gathers a group only through the groups resolved
/// before it, so a node below a cycle that the sorter puts after the group
/// stays in the tree, here a node that closes a cycle. Maven 3.9.11 then
/// fails with a StackOverflowError, its JavaDependencyContextRefiner
/// walking the cycle without end, and so does raeva in the 3.9 mode, naming
/// the cycle. Maven 3.10.0 resolves each graph as raeva does.
#[tokio::test]
async fn a_cycle_left_after_conflict_resolution_fails_in_the_39_mode() {
    let cases: [(&str, &[&str], &str, &str); 3] = [
        (
            "c:2 g:1",
            &[
                "b:2 > b:1 f:1",
                "c:2 > e:1",
                "e:1 > g:2 b:2",
                "f:1 > f:2",
                "g:2 > f:1",
            ],
            "b:2 c:2 e:1 f:1 g:1",
            "g:f:1 -> g:f:2",
        ),
        (
            "c:2 b:2",
            &[
                "b:1 > f:1",
                "b:2 > g:1",
                "c:2 > b:1",
                "d:1 > f:1",
                "e:2 > f:2 g:1",
                "f:2 > d:1",
                "g:1 > e:2 g:1",
            ],
            "b:2 c:2 d:1 e:2 f:2 g:1",
            "g:f:2 -> g:d:1 -> g:f:1",
        ),
        (
            "d:1 b:2",
            &[
                "a:1 > c:1",
                "b:1 > c:1",
                "c:2 > a:1",
                "d:1 > b:1 g:1",
                "e:1 > c:2 g:1",
                "g:1 > g:2 e:1",
            ],
            "a:1 b:2 c:2 d:1 e:1 g:1",
            "g:c:2 -> g:a:1 -> g:c:1",
        ),
    ];
    for (roots, lines, resolved, cycle) in cases {
        let mut lines: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
        for name in ["a", "b", "c", "d", "e", "f", "g"] {
            for version in ["1", "2"] {
                let coord = format!("{name}:{version}");
                if !(lines.iter()).any(|line| line.split(' ').next() == Some(&coord)) {
                    lines.push(coord);
                }
            }
        }
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let solved = Solver::new(&maven_310(backend(&lines)))
            .solve(root(roots))
            .await;
        assert_eq!(render(solved), resolved, "{roots}");
        let solved = Solver::new(&backend(&lines)).solve(root(roots)).await;
        let error = render(solved);
        assert!(
            error.starts_with("ERR UnmediatedCycle") && error.contains(cycle),
            "{roots}: {error}"
        );
    }
}
