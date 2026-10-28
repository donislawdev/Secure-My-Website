#[test]
fn desktop_view_uses_central_colors_and_typography() {
    // Narrow guard: named colors, typography, spacing and radii only.
    // It does not assess layout quality, SVG geometry or media-query breakpoints.
    let css = include_str!("../../../apps/desktop/src/styles.css");
    for declaration in css.split(';') {
        let declaration = declaration.rsplit('{').next().unwrap_or_default().trim();
        let Some((property, value)) = declaration.split_once(':') else {
            continue;
        };
        let property = property.trim();
        let value = value.trim();
        if [
            "color",
            "background",
            "font-size",
            "font-weight",
            "font-family",
            "border-radius",
            "padding",
            "margin",
            "gap",
        ]
        .contains(&property)
        {
            assert!(!value.contains('#'), "color literal in {property}");
            assert!(
                value.contains("var(")
                    || ["transparent", "inherit", "none", "0", "auto"].contains(&value),
                "unnamed design value: {property}: {value}"
            );
        }
    }
    let app = include_str!("../../../apps/desktop/src/App.tsx");
    assert!(!app.contains("dangerouslySetInnerHTML"));
    assert!(
        !app.contains("style={{"),
        "static visual styles belong in the stylesheet"
    );
}
