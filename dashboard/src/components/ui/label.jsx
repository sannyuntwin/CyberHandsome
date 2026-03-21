import * as React from "react"

const Label = React.forwardRef((props, ref) => {
  return (
    <label
      className={`text-sm font-medium leading-none peer-disabled:cursor-not-allowed peer-disabled:opacity-70 ${props.className || ''}`}
      ref={ref}
      {...props}
    />
  )
})
Label.displayName = "Label"

export { Label }
