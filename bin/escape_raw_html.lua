-- Convert raw HTML blocks and inlines to literal text so Pandoc escapes them.
function RawInline(el)
  if el.format and el.format:match("html") then
    return pandoc.Str(el.text)
  end
end

function RawBlock(el)
  if el.format and el.format:match("html") then
    return pandoc.Para({ pandoc.Str(el.text) })
  end
end
