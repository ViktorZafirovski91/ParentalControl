import { ElementRef, Injector, afterNextRender } from '@angular/core';

/** Moves keyboard and screen-reader focus to an element once the current change has rendered. */
export function focusAfterRender(injector: Injector, target: () => ElementRef<HTMLElement> | HTMLElement | undefined): void {
  afterNextRender(
    {
      write: () => {
        const ref = target();
        const element = ref instanceof ElementRef ? ref.nativeElement : ref;
        element?.focus();
      },
    },
    { injector },
  );
}

/** Focuses the first form control marked invalid inside a container. */
export function focusFirstInvalid(injector: Injector, container: () => ElementRef<HTMLElement> | undefined): void {
  focusAfterRender(injector, () => container()?.nativeElement.querySelector<HTMLElement>('[aria-invalid="true"]') ?? undefined);
}
